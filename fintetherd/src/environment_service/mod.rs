//! Opt-in, grant-bound environment provisioning over the signed owner channel.
mod execution_trace;
#[cfg(test)]
mod guarded_boundary;
mod https_fetch;
mod project;
mod recipes;
mod runtime_guarded;
mod workspace;
use anyhow::{ensure, Context, Result};
use fintether_protocol::{
    envelope::now_ms,
    environment::{self as wire, digest, Binding, Call, Lease, Operation, Reply},
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{watch, Semaphore};

/// The only implemented preparation/workspace execution mode: programs run
/// as the daemon OS account. Path validation is not an OS sandbox.
pub const ACCOUNT_PERMISSIONS_MODE: &str = "os_account_permissions";
/// Guarded (FinShield-backed) workspace execution.
pub const GUARDED_MODE: &str = "finsafe";
pub const GUARDED_WORKSPACE_CONSENT_REQUIRED: &str =
    "explicit guarded workspace consent required (allow_guarded_workspace: true)";
pub const ISOLATION_MODE_UNKNOWN: &str =
    "unknown workspace isolation mode; refusing without account-permission fallback";
pub const ISOLATION_BANNER: &str = "Workspace execution: os_account_permissions (programs run as the daemon OS account; not an OS sandbox)";
pub const GUARDED_ISOLATION_BANNER: &str = "Workspace execution: finsafe (preparation and task subprocesses run via FinShield; not an OS sandbox for the daemon itself)";
pub const GUARDED_REQUIRES_INVOKER: &str =
    "workspace isolation mode finsafe requires finsafe execution backend and FinSafe CLI";
pub const GUARDED_PLATFORM_UNSUPPORTED: &str =
    "guarded_platform_unsupported: FinShield guarded workspace execution is not supported on this OS";

/// Capability report for account-permission mode (default when no environment service).
pub fn isolation_report_account_default() -> Value {
    json!({
        "selected_mode": ACCOUNT_PERMISSIONS_MODE,
        "effective_mode": ACCOUNT_PERMISSIONS_MODE,
        "execution_backend": "builtin",
        "os_sandbox": false,
        "owner_acknowledged": true,
        "supported_modes": [ACCOUNT_PERMISSIONS_MODE],
        "unsupported_modes": [{"mode": GUARDED_MODE, "status": "requires_allow_guarded_workspace_and_finsafe_cli"}],
    })
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    allowed_recipes: Vec<String>,
    #[serde(default)]
    allow_account_permissions: bool,
    /// Required owner acknowledgement when `isolation_mode` is `finsafe`.
    #[serde(default)]
    allow_guarded_workspace: bool,
    /// Normalized to `None` after validation so an explicit
    /// `os_account_permissions` keeps the omitted-field policy digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    isolation_mode: Option<String>,
    /// Workspace-task FinShield network: omitted/`none` (no network) or `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    guarded_task_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_execution: Option<workspace::ExecutionPolicy>,
}

fn normalize_isolation_mode(p: &mut Policy) -> Result<()> {
    let raw = p.isolation_mode.take();
    match raw.as_deref() {
        None | Some("") | Some(ACCOUNT_PERMISSIONS_MODE) => {
            p.isolation_mode = None;
        }
        Some(GUARDED_MODE) => {
            ensure!(
                p.allow_guarded_workspace,
                "{}",
                GUARDED_WORKSPACE_CONSENT_REQUIRED
            );
            p.isolation_mode = Some(GUARDED_MODE.into());
        }
        Some(_) => anyhow::bail!(ISOLATION_MODE_UNKNOWN),
    }
    match p.guarded_task_network.as_deref() {
        None | Some("") | Some("none") => p.guarded_task_network = None,
        Some("host") => {}
        Some(_) => anyhow::bail!(
            "unknown guarded_task_network; refusing without account-permission fallback"
        ),
    }
    Ok(())
}
fn policy(path: &Path) -> Result<(Policy, String)> {
    #[cfg(unix)]
    let text = {
        use std::{
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        let m = file.metadata()?;
        ensure!(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o077 == 0
                && m.len() <= 8192,
            "private bounded environment policy required"
        );
        let mut text = String::new();
        file.take(8193).read_to_string(&mut text)?;
        ensure!(text.len() <= 8192, "environment policy too large");
        text
    };
    #[cfg(not(unix))]
    let text = {
        let m = fs::symlink_metadata(path)?;
        ensure!(
            m.is_file() && !m.file_type().is_symlink() && m.len() <= 8192,
            "private bounded environment policy required"
        );
        crate::declared_tools::config::secure_owner_read(path)?;
        fs::read_to_string(path)?
    };
    let mut p: Policy = serde_json::from_str(&text)?;
    normalize_isolation_mode(&mut p)?;
    p.allowed_recipes.sort();
    ensure!(
        !p.allowed_recipes.windows(2).any(|w| w[0] == w[1]),
        "duplicate environment recipe"
    );
    let guarded = p.isolation_mode.as_deref() == Some(GUARDED_MODE);
    ensure!(
        (guarded || p.allow_account_permissions)
            && !p.allowed_recipes.is_empty()
            && p.allowed_recipes.len() <= 4,
        "explicit environment execution consent required"
    );
    for r in &p.allowed_recipes {
        recipes::language(r)?;
    }
    if let Some(execution) = &p.workspace_execution {
        execution.validate()?;
    }
    {
        let policy_digest = digest(&p);
        Ok((p, policy_digest))
    }
}

/// Execution mode and task network required by one loaded policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Isolation {
    pub guarded: bool,
    pub host_task_network: bool,
}
impl Isolation {
    pub fn task_network(&self) -> &'static str {
        if self.host_task_network {
            "host"
        } else {
            "none"
        }
    }
}

/// Refuses a policy that this process cannot honour, e.g. guarded mode
/// without the FinShield invoker configured when `connect` started.
fn isolation_for(p: &Policy, has_invoker: bool) -> Result<Isolation> {
    let guarded = p.isolation_mode.as_deref() == Some(GUARDED_MODE);
    if guarded {
        #[cfg(target_os = "windows")]
        anyhow::bail!("{}", GUARDED_PLATFORM_UNSUPPORTED);
        ensure!(has_invoker, "{}", GUARDED_REQUIRES_INVOKER);
    }
    Ok(Isolation {
        guarded,
        host_task_network: p.guarded_task_network.as_deref() == Some("host"),
    })
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Workspace {
    binding: Binding,
    workspace_id: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    binding: Binding,
    workspace_id: String,
    recipe_id: String,
    recipe_version: String,
    runtime: Value,
    packages: Value,
    lock_digest: String,
    policy_digest: String,
    expires_at: i64,
    protection: String,
    actions: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedPlan {
    plan_id: String,
    plan_digest: String,
    plan: Plan,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Job {
    binding: Binding,
    pub preparation_id: String,
    pub plan_digest: String,
    plan_id: String,
    state: String,
    stage: String,
    updated_at: i64,
    environment_id: Option<String>,
    error_code: Option<String>,
    diagnostic: Option<String>,
    logs: Vec<String>,
    verification: Option<Value>,
    #[serde(default)]
    logs_truncated: bool,
}
struct Active {
    cancel: watch::Sender<bool>,
    binding: Binding,
    plan_digest: String,
    lease: i64,
    policy_digest: String,
    hard_expiry: i64,
}
const JOBS_PER_BINDING: usize = 64;
const PLANS_PER_BINDING: usize = 64;
const WORKSPACES_PER_BINDING: usize = 16;
const DISCOVERY_READY_LIMIT: usize = 16;

struct Inner {
    root: PathBuf,
    /// The device data folder that holds `root`, the device identity and
    /// the audit logs.
    data: PathBuf,
    policy: PathBuf,
    /// Isolation of the most recently loaded policy; reports only. Subprocess
    /// contexts come from `admitted_isolation`, which reloads the policy.
    isolation: Mutex<Isolation>,
    finsafe: Option<Arc<dyn crate::finsafe::FinSafeInvoker>>,
    active: Mutex<HashMap<String, Active>>,
    /// First cancellation cause per active job; lock only after `active`.
    cancel_reasons: Mutex<HashMap<String, &'static str>>,
    /// Serializes quota checks with the record write they authorize.
    records: Mutex<()>,
    permits: Arc<Semaphore>,
    audit: fintether_audit::ChainedJsonl,
    runtime_jobs: [tokio::sync::Mutex<()>; 2],
    snapshot_jobs: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}
impl Inner {
    fn request_cancel(&self, id: &str, active: &Active, reason: &'static str) {
        self.cancel_reasons
            .lock()
            .entry(id.to_owned())
            .or_insert(reason);
        let _ = active.cancel.send(true);
    }
}
#[derive(Clone)]
pub struct Service(Arc<Inner>);
impl Service {
    pub fn guarded_workspace_runs(&self) -> bool {
        self.loaded_isolation().guarded
    }

    fn loaded_isolation(&self) -> Isolation {
        *self.0.isolation.lock()
    }

    fn current_policy(&self) -> Result<(Policy, String, Isolation)> {
        let (p, policy_digest) = policy(&self.0.policy)?;
        let isolation = isolation_for(&p, self.0.finsafe.is_some())?;
        *self.0.isolation.lock() = isolation;
        Ok((p, policy_digest, isolation))
    }

    /// Isolation for the next subprocess of an active job. The policy is
    /// reloaded and must still be the one the job was admitted under.
    pub(super) fn admitted_isolation(&self, job_id: &str) -> Result<Isolation> {
        let admitted = self
            .0
            .active
            .lock()
            .get(job_id)
            .map(|a| a.policy_digest.clone())
            .context("authorization_ended")?;
        let (_, current, isolation) = self.current_policy().context("policy_changed")?;
        ensure!(current == admitted, "policy_changed");
        Ok(isolation)
    }

    pub fn protection_label(&self) -> &'static str {
        if self.guarded_workspace_runs() {
            GUARDED_MODE
        } else {
            ACCOUNT_PERMISSIONS_MODE
        }
    }

    pub fn workspace_task_execution_backend(&self) -> &'static str {
        if self.guarded_workspace_runs() {
            "finsafe"
        } else {
            "builtin"
        }
    }

    /// Policy roots for a guarded subprocess working in `root`. The sandbox
    /// normally sits inside the data folder, so the things to keep away from
    /// the subprocess are listed one by one: every entry of the device data
    /// folder, and every entry of the environment store except the managed
    /// runtimes, the frozen snapshots and the scratch area.
    pub(super) fn prep_snapshot_roots(&self, root: &Path) -> crate::finsafe::PolicyRoots {
        let mut protected =
            crate::finsafe::entries_to_protect(&self.0.data, root, &["remote-environments"]);
        protected.extend(crate::finsafe::entries_to_protect(
            &self.0.root,
            root,
            &["runtimes", "snapshots", "tmp"],
        ));
        let readable = ["runtimes", "snapshots"]
            .into_iter()
            .map(|name| self.0.root.join(name))
            .collect();
        crate::finsafe::PolicyRoots {
            read_root: root.to_path_buf(),
            sandbox_root: root.to_path_buf(),
            data_dir: self.0.root.clone(),
            policy_dir: self.0.root.join("finsafe-policies"),
            protected,
            readable,
        }
    }

    pub(super) fn run_command_context_for_snapshot(
        &self,
        root: &Path,
        for_workspace_task: bool,
        isolation: Isolation,
    ) -> crate::declared_tools::process::RunCommandContext {
        let policy_roots = self.prep_snapshot_roots(root);
        if isolation.guarded {
            crate::declared_tools::process::RunCommandContext {
                finsafe: self.0.finsafe.clone(),
                policy_roots,
                finsafe_workspace_task: for_workspace_task,
                finsafe_environment_prep: !for_workspace_task,
                finsafe_environment_https_fetch: false,
                finsafe_task_network: isolation.task_network().into(),
            }
        } else {
            crate::declared_tools::process::RunCommandContext::builtin(policy_roots)
        }
    }

    pub fn isolation_report(&self) -> Value {
        if self.guarded_workspace_runs() {
            json!({
                "selected_mode": GUARDED_MODE,
                "effective_mode": GUARDED_MODE,
                "execution_backend": "finsafe",
                "os_sandbox": true,
                "owner_acknowledged": true,
                "guarded_workspace_acknowledged": true,
                "supported_modes": [ACCOUNT_PERMISSIONS_MODE, GUARDED_MODE],
                "unsupported_modes": [],
                "workspace_task_execution_backend": "finsafe",
                "preparation_execution_backend": "finsafe",
                "guarded_task_network": self.loaded_isolation().task_network(),
                "windows_guarded_status": "unverified",
            })
        } else {
            isolation_report_account_default()
        }
    }

    pub fn connect_isolation_banner(&self) -> &'static str {
        if self.guarded_workspace_runs() {
            GUARDED_ISOLATION_BANNER
        } else {
            ISOLATION_BANNER
        }
    }

    pub fn open(
        data: &Path,
        policy_path: PathBuf,
        finsafe: Option<Arc<dyn crate::finsafe::FinSafeInvoker>>,
    ) -> Result<Self> {
        let (policy_snapshot, _) = policy(&policy_path)?;
        let isolation = isolation_for(&policy_snapshot, finsafe.is_some())?;
        let root = data.join("remote-environments");
        // Creates/protects native private storage; shared runtime cache sits here.
        fintether_runtime::Manager::new(&root)?;
        let root = root.canonicalize()?;
        for name in [
            "workspaces",
            "plans",
            "jobs",
            "snapshots",
            "tmp",
            "executions",
        ] {
            private_subdir(&root.join(name))?;
        }
        let audit_path = root.join("events.jsonl");
        if audit_path.exists() {
            ensure!(
                fintether_audit::verify_chain(&audit_path)?.ok,
                "environment audit invalid"
            );
        }
        let audit = fintether_audit::ChainedJsonl::open(
            audit_path,
            fintether_audit::JsonlOptions {
                fsync_each: true,
                max_bytes: 8 * 1024 * 1024,
            },
        )?;
        let service = Self(Arc::new(Inner {
            data: crate::finsafe::canonicalize_policy_root(data),
            root,
            policy: policy_path,
            isolation: Mutex::new(isolation),
            finsafe,
            active: Mutex::new(HashMap::new()),
            cancel_reasons: Mutex::new(HashMap::new()),
            records: Mutex::new(()),
            permits: Arc::new(Semaphore::new(2)),
            audit,
            runtime_jobs: [tokio::sync::Mutex::new(()), tokio::sync::Mutex::new(())],
            snapshot_jobs: Mutex::new(HashMap::new()),
        }));
        for path in service.job_record_paths()? {
            let mut job: Job = read_json(&path)?;
            if job.state == "running" {
                job.state = "interrupted".into();
                job.stage = "interrupted".into();
                job.error_code = Some("daemon_restarted".into());
                service.save_job(&job)?;
            }
        }
        service.recover_executions()?;
        let monitor = service.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let current = monitor.current_policy().ok().map(|(_, d, _)| d);
                for (id, active) in monitor.0.active.lock().iter() {
                    let now = now_ms();
                    let reason = if current.as_ref() != Some(&active.policy_digest) {
                        "policy_changed"
                    } else if now >= active.hard_expiry {
                        "consent_expired"
                    } else if now >= active.lease {
                        "authority_lease_expired"
                    } else {
                        continue;
                    };
                    monitor.0.request_cancel(id, active, reason);
                }
                // Release the monitor when only its own reference remains.
                if Arc::strong_count(&monitor.0) == 1 {
                    break;
                }
            }
        });
        Ok(service)
    }
    pub fn descriptors() -> Vec<fintether_protocol::tool::ToolDescriptor> {
        [
            "get_device_environments",
            "create_device_workspace",
            "plan_workspace_environment",
            "prepare_workspace_environment",
            "get_environment_preparation",
            "cancel_environment_preparation",
        ]
        .into_iter()
        .chain(fintether_protocol::workspace::TOOL_NAMES.iter().copied())
        .map(|name| fintether_protocol::tool::ToolDescriptor {
            name: name.into(),
            description: "Grant-bound managed environment service".into(),
            intent: if fintether_protocol::workspace::read_tool(name)
                || matches!(
                    name,
                    "get_device_environments" | "get_environment_preparation"
                ) {
                fintether_protocol::tool::ToolIntent::Read
            } else {
                fintether_protocol::tool::ToolIntent::Write
            },
            input_schema: json!({"type":"object"}),
            long_running: false,
        })
        .collect()
    }
    pub fn stop_connection(&self) {
        for (id, a) in self.0.active.lock().iter() {
            self.0.request_cancel(id, a, "connection_lost");
        }
    }
    pub fn lease(&self, lease: Lease) -> Result<()> {
        let mut active = self.0.active.lock();
        if let Some(a) = active.get_mut(&lease.preparation_id) {
            ensure!(
                a.binding == lease.binding && a.plan_digest == lease.plan_digest,
                "lease binding mismatch"
            );
            if lease.valid_until == 0 {
                self.0
                    .request_cancel(&lease.preparation_id, a, "authority_revoked");
            } else {
                let now = now_ms();
                ensure!(
                    lease.valid_until > now
                        && lease.valid_until <= now + wire::LEASE_MS + wire::LEASE_SKEW_MS,
                    "invalid lease duration"
                );
                a.lease = lease.valid_until;
            }
        }
        Ok(())
    }
    pub fn handle(&self, call: &Call) -> Reply {
        let result = self.operation(call);
        let (value, error_code) = match result {
            Ok(v) => (Some(v), None),
            Err(e) => (None, Some(e.to_string().chars().take(160).collect())),
        };
        let mut reply = Reply {
            request_id: call.request_id.clone(),
            request_digest: digest(call),
            value,
            error_code,
        };
        if matches!(call.operation, Operation::Discover {}) {
            // Include the wire envelope, UTF-8 and JSON escaping in the budget.
            // The record cap alone cannot bound variable-sized verification data.
            while !reply.matches(call) {
                let Some(value) = reply.value.as_mut() else {
                    break;
                };
                let environments = value["environments"]
                    .as_array_mut()
                    .expect("discovery environments");
                if environments.pop().is_none() {
                    break;
                }
                value["environments_truncated"] = json!(true);
            }
        }
        reply
    }
    fn operation(&self, call: &Call) -> Result<Value> {
        if !call.valid_for_device(now_ms()) {
            self.0.audit.append("environment_call_refused",json!({"request_id":call.request_id,"expires_at":call.expires_at,"observed_at":now_ms(),"operation_valid":call.operation.valid()}))?;
            anyhow::bail!("invalid_environment_call");
        }
        let (p, policy_digest, _) = self.current_policy().context("environment_policy_denied")?;
        match &call.operation {
            Operation::Workspace { request } => {
                self.workspace_operation(call, request, &p, &policy_digest)
            }
            Operation::Discover {} => {
                let mut providers = Vec::new();
                for recipe in &p.allowed_recipes {
                    let language = recipes::language(recipe)?;
                    let runtime = fintether_runtime::catalog::host_package(language);
                    let supported = runtime.is_ok() && recipes::packages(recipe).is_ok();
                    providers.push(json!({"recipe_id":recipe,"language":language,"preparable":supported,"runtime_version":runtime.as_ref().ok().map(|r|&r.version),"capabilities":if recipe.ends_with("-pptx"){vec!["run","presentation_generation"]}else{vec!["run"]},"lock_digest":recipes::lock_digest(recipe)}));
                }
                let mut ready = Vec::new();
                for path in self.job_record_paths()? {
                    let job: Job = read_json(&path)?;
                    if job.binding == call.binding && job.state == "ready" {
                        if let Some(id) = job.environment_id {
                            if self
                                .0
                                .root
                                .join("snapshots")
                                .join(&id)
                                .join("verified.json")
                                .is_file()
                                && !ready.iter().any(|v: &Value| v["environment_id"] == id)
                            {
                                ready.push(json!({"environment_id":id,"verified_at":job.updated_at,"verification":job.verification}));
                            }
                        }
                    }
                }
                ready.sort_by_key(|v| std::cmp::Reverse(v["verified_at"].as_i64().unwrap_or(0)));
                let environments_truncated = ready.len() > DISCOVERY_READY_LIMIT;
                ready.truncate(DISCOVERY_READY_LIMIT);
                Ok(
                    json!({"execution_api_available":true,"platform":{"os":std::env::consts::OS,"arch":std::env::consts::ARCH},"providers":providers,"environments":ready,"environments_truncated":environments_truncated,"protection":self.protection_label(),"isolation":self.isolation_report(),"limits":{"concurrent_preparations":2,"job_timeout_seconds":600,"authorization_lease_ms":wire::LEASE_MS,"authorization_lease_skew_ms":wire::LEASE_SKEW_MS}}),
                )
            }
            Operation::CreateWorkspace { idempotency_key } => {
                let _records = self.0.records.lock();
                let id = digest(&(&call.binding, idempotency_key));
                let path = self.0.root.join("workspaces").join(&id);
                if path.exists() {
                    let saved: Workspace = read_json(&path.join("workspace.json"))
                        .map_err(|_| anyhow::anyhow!("workspace_denied"))?;
                    ensure!(saved.binding == call.binding, "workspace_denied");
                } else {
                    ensure!(
                        self.count_workspaces(&call.binding)? < WORKSPACES_PER_BINDING,
                        "workspace_limit"
                    );
                    private_subdir(&path)?;
                    write_json(
                        &self.0.root.join("tmp"),
                        &path.join("workspace.json"),
                        &Workspace {
                            binding: call.binding.clone(),
                            workspace_id: id.clone(),
                        },
                    )?;
                }
                Ok(json!({"workspace_id":id}))
            }
            Operation::Plan {
                workspace_id,
                recipe_id,
            } => {
                self.workspace(&call.binding, workspace_id)?;
                ensure!(p.allowed_recipes.contains(recipe_id), "recipe_denied");
                let runtime =
                    fintether_runtime::catalog::host_package(recipes::language(recipe_id)?)?;
                let plan = Plan {
                    binding: call.binding.clone(),
                    workspace_id: workspace_id.clone(),
                    recipe_id: recipe_id.clone(),
                    recipe_version: recipes::VERSION.into(),
                    runtime: serde_json::to_value(runtime)?,
                    packages: recipes::packages(recipe_id)?,
                    lock_digest: recipes::lock_digest(recipe_id),
                    policy_digest,
                    expires_at: now_ms() + 600_000,
                    protection: "os_account_permissions".into(),
                    actions: vec![
                        "download_verified_packages".into(),
                        "install_without_package_hooks".into(),
                        "execute_runtime_and_dependency_probes".into(),
                    ],
                };
                let id = digest(&plan);
                let saved = SavedPlan {
                    plan_id: id.clone(),
                    plan_digest: id,
                    plan,
                };
                let _records = self.0.records.lock();
                let plan_path = self.0.root.join("plans").join(&saved.plan_id);
                if !plan_path.exists() {
                    ensure!(
                        self.reclaim_and_count_plans(&call.binding)? < PLANS_PER_BINDING,
                        "plan_limit"
                    );
                }
                write_json(&self.0.root.join("tmp"), &plan_path, &saved)?;
                Ok(serde_json::to_value(saved)?)
            }
            Operation::Prepare {
                plan_id,
                plan_digest,
                idempotency_key,
            } => {
                // Serialize the plan read and job creation with plan reclamation.
                let _records = self.0.records.lock();
                let saved: SavedPlan = read_json(&self.0.root.join("plans").join(plan_id))
                    .map_err(|_| anyhow::anyhow!("plan_denied"))?;
                ensure!(
                    saved.plan_id == *plan_id
                        && saved.plan_digest == *plan_digest
                        && digest(&saved.plan) == *plan_digest
                        && saved.plan.binding == call.binding,
                    "plan_denied"
                );
                self.workspace(&call.binding, &saved.plan.workspace_id)?;
                let id = digest(&(&call.binding, "prepare", idempotency_key));
                let path = self.0.root.join("jobs").join(&id);
                if path.exists() {
                    let j = self.load_job(&call.binding, &id)?;
                    ensure!(
                        j.plan_digest == *plan_digest && j.plan_id == *plan_id,
                        "preparation_identity_conflict"
                    );
                    return self.public_job(&j);
                }
                ensure!(
                    saved.plan.recipe_version == recipes::VERSION
                        && saved.plan.runtime
                            == serde_json::to_value(fintether_runtime::catalog::host_package(
                                recipes::language(&saved.plan.recipe_id)?
                            )?)?
                        && saved.plan.lock_digest == recipes::lock_digest(&saved.plan.recipe_id)
                        && saved.plan.packages == recipes::packages(&saved.plan.recipe_id)?,
                    "plan_recipe_changed"
                );
                ensure!(
                    saved.plan.expires_at > now_ms()
                        && saved.plan.policy_digest == policy_digest
                        && p.allowed_recipes.contains(&saved.plan.recipe_id),
                    "plan_expired_or_policy_changed"
                );
                self.make_room_for_job(&call.binding)?;
                let occupying = self
                    .stored_jobs()?
                    .into_iter()
                    .filter(|job| job.binding == call.binding)
                    .count();
                ensure!(occupying < JOBS_PER_BINDING, "preparation_limit");
                let permit = self
                    .0
                    .permits
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| anyhow::anyhow!("environment_busy"))?;
                let (cancel, rx) = watch::channel(false);
                let job = Job {
                    binding: call.binding.clone(),
                    preparation_id: id.clone(),
                    plan_digest: plan_digest.clone(),
                    plan_id: plan_id.clone(),
                    state: "running".into(),
                    stage: "queued".into(),
                    updated_at: now_ms(),
                    environment_id: None,
                    error_code: None,
                    diagnostic: None,
                    logs: vec![],
                    verification: None,
                    logs_truncated: false,
                };
                self.save_job(&job)?;
                self.0.active.lock().insert(
                    id.clone(),
                    Active {
                        cancel,
                        binding: call.binding.clone(),
                        plan_digest: plan_digest.clone(),
                        lease: now_ms() + wire::LEASE_MS,
                        policy_digest,
                        hard_expiry: i64::MAX,
                    },
                );
                let service = self.clone();
                let started = job.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let outcome = tokio::time::timeout(
                        std::time::Duration::from_secs(600),
                        service.prepare(&started, &saved.plan, rx.clone()),
                    )
                    .await;
                    let timed_out = outcome.is_err();
                    let result = match outcome {
                        Ok(v) => v,
                        Err(_) => {
                            if let Some(a) = service.0.active.lock().get(&started.preparation_id) {
                                let _ = a.cancel.send(true);
                            }
                            Err(anyhow::anyhow!("preparation_timed_out"))
                        }
                    };
                    let mut done = service
                        .load_job(&started.binding, &started.preparation_id)
                        .unwrap_or(started);
                    // A snapshot that already verified stays ready. Cancellation
                    // that arrives in the gap after publish must not hide it.
                    match classify_finish(result.is_ok(), timed_out, *rx.borrow()) {
                        Finish::Ready => {
                            if let Ok((id, verification)) = result {
                                done.state = "ready".into();
                                done.environment_id = Some(id);
                                done.verification = Some(verification);
                                done.error_code = None;
                            }
                        }
                        Finish::TimedOut => {
                            done.state = "failed".into();
                            done.error_code = Some("preparation_timed_out".into());
                        }
                        Finish::Cancelled => {
                            done.state = "cancelled".into();
                            done.error_code = Some("cancelled_or_authorization_ended".into());
                        }
                        Finish::Failed => {
                            done.state = "failed".into();
                            if let Err(e) = result {
                                done.error_code =
                                    Some(execution_trace::preparation_error_code(&e).into());
                                done.diagnostic =
                                    Some(format!("{e:#}").chars().take(1500).collect());
                            } else {
                                done.error_code = Some("preparation_failed".into());
                            }
                        }
                    }
                    done.stage = done.state.clone();
                    done.updated_at = now_ms();
                    let _ = service.save_job(&done);
                    service.0.active.lock().remove(&done.preparation_id);
                    service.0.cancel_reasons.lock().remove(&done.preparation_id);
                });
                self.public_job(&job)
            }
            Operation::Get { preparation_id } => {
                self.public_job(&self.load_job(&call.binding, preparation_id)?)
            }
            Operation::Cancel { preparation_id } => {
                let j = self.load_job(&call.binding, preparation_id)?;
                if let Some(a) = self.0.active.lock().get(preparation_id) {
                    self.0.request_cancel(preparation_id, a, "cancel_requested");
                }
                Ok(
                    json!({"preparation_id":preparation_id,"cancellation_requested":j.state=="running","state":j.state}),
                )
            }
        }
    }
    fn workspace(&self, binding: &Binding, id: &str) -> Result<Workspace> {
        ensure!(wire::identifier(id), "invalid_workspace");
        let w: Workspace = read_json(
            &self
                .0
                .root
                .join("workspaces")
                .join(id)
                .join("workspace.json"),
        )
        .map_err(|_| anyhow::anyhow!("workspace_denied"))?;
        ensure!(
            &w.binding == binding && w.workspace_id == id,
            "workspace_denied"
        );
        Ok(w)
    }
    fn load_job(&self, binding: &Binding, id: &str) -> Result<Job> {
        ensure!(wire::identifier(id), "invalid_preparation");
        // Missing and foreign records use one code. The id is a digest, and
        // an IO error would otherwise tell those two cases apart.
        let j: Job = read_json(&self.0.root.join("jobs").join(id))
            .map_err(|_| anyhow::anyhow!("preparation_denied"))?;
        ensure!(
            &j.binding == binding && j.preparation_id == id,
            "preparation_denied"
        );
        Ok(j)
    }
    fn job_record_paths(&self) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(self.0.root.join("jobs"))? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if wire::identifier(&name) {
                paths.push(entry.path());
            }
        }
        Ok(paths)
    }
    fn stored_jobs(&self) -> Result<Vec<Job>> {
        self.job_record_paths()?
            .iter()
            .map(|path| read_json(path))
            .collect()
    }
    fn count_workspaces(&self, binding: &Binding) -> Result<usize> {
        let mut count = 0;
        for entry in fs::read_dir(self.0.root.join("workspaces"))? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !wire::identifier(&name) {
                continue;
            }
            let saved: Workspace = read_json(&entry.path().join("workspace.json"))
                .map_err(|_| anyhow::anyhow!("workspace_denied"))?;
            if saved.binding == *binding {
                count += 1;
            }
        }
        Ok(count)
    }
    /// Called under `records`. Keep plans referenced by any retained job so
    /// running preparations and idempotent retries retain their frozen plan.
    /// Those expired plans are bounded by the job cap, not the live-plan quota.
    fn reclaim_and_count_plans(&self, binding: &Binding) -> Result<usize> {
        let referenced: HashSet<_> = self
            .stored_jobs()?
            .into_iter()
            .filter(|job| job.binding == *binding)
            .map(|job| job.plan_id)
            .collect();
        let now = now_ms();
        let mut count = 0;
        for entry in fs::read_dir(self.0.root.join("plans"))? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !wire::identifier(&name) {
                continue;
            }
            let saved: SavedPlan =
                read_json(&entry.path()).map_err(|_| anyhow::anyhow!("plan_denied"))?;
            if saved.plan.binding == *binding {
                if saved.plan.expires_at <= now {
                    if !referenced.contains(&name) {
                        fs::remove_file(entry.path())?;
                    }
                    continue;
                }
                count += 1;
            }
        }
        Ok(count)
    }
    /// Drop the oldest terminal job for this binding when it is at the cap.
    /// Ready and running jobs stay. Another grant's records are not touched.
    fn make_room_for_job(&self, binding: &Binding) -> Result<()> {
        let mut mine = Vec::new();
        for job in self.stored_jobs()? {
            if job.binding == *binding {
                mine.push(job);
            }
        }
        if mine.len() < JOBS_PER_BINDING {
            return Ok(());
        }
        let active = self.0.active.lock();
        mine.retain(|job| {
            matches!(job.state.as_str(), "failed" | "cancelled" | "interrupted")
                && !active.contains_key(&job.preparation_id)
        });
        drop(active);
        mine.sort_by_key(|job| job.updated_at);
        let Some(old) = mine.first() else {
            anyhow::bail!("preparation_limit");
        };
        fs::remove_file(self.0.root.join("jobs").join(&old.preparation_id))?;
        Ok(())
    }
    fn save_job(&self, j: &Job) -> Result<()> {
        self.0.audit.append("environment_job",json!({"preparation_id":j.preparation_id,"binding_digest":digest(&j.binding),"plan_digest":j.plan_digest,"state":j.state,"stage":j.stage,"environment_id":j.environment_id}))?;
        write_json(
            &self.0.root.join("tmp"),
            &self.0.root.join("jobs").join(&j.preparation_id),
            j,
        )
    }
    fn public_job(&self, j: &Job) -> Result<Value> {
        Ok(
            json!({"preparation_id":j.preparation_id,"plan_digest":j.plan_digest,"state":j.state,"stage":j.stage,"updated_at":j.updated_at,"environment_id":j.environment_id,"error_code":j.error_code,"diagnostic":j.diagnostic,"logs":j.logs,"logs_truncated":j.logs_truncated,"verification":j.verification}),
        )
    }
    fn stage(&self, j: &Job, stage: &str, log: Option<&str>) -> Result<()> {
        let mut j = self.load_job(&j.binding, &j.preparation_id)?;
        j.stage = stage.into();
        j.updated_at = now_ms();
        if let Some(log) = log {
            if j.logs.len() == 8 {
                j.logs.remove(0);
                j.logs_truncated = true;
            }
            if log.chars().count() > 240 {
                j.logs_truncated = true;
            }
            j.logs.push(log.chars().take(240).collect());
        }
        self.save_job(&j)
    }
}
pub struct ConnectionGuard(pub Option<Service>);
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(s) = &self.0 {
            s.stop_connection();
        }
    }
}
fn private_subdir(path: &Path) -> Result<()> {
    if !path.exists() {
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(path)?;
    }
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && !m.file_type().is_symlink(),
        "unsafe environment directory"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            m.file_attributes() & 0x400 == 0,
            "environment reparse directory denied"
        );
        fintether_runtime::apply_private_dacl(path)?;
    }
    Ok(())
}
fn write_json(tmp: &Path, path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write;
    // Temp files stay out of jobs/, plans/ and workspaces/. A crash between
    // create and persist must not make the next open parse a partial record.
    let mut file = tempfile::NamedTempFile::new_in(tmp)?;
    let data = serde_json::to_vec(value)?;
    ensure!(data.len() <= 32768, "environment record too large");
    file.write_all(&data)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}
enum Finish {
    Ready,
    TimedOut,
    Cancelled,
    Failed,
}
fn classify_finish(succeeded: bool, timed_out: bool, cancelled: bool) -> Finish {
    if succeeded {
        Finish::Ready
    } else if timed_out {
        Finish::TimedOut
    } else if cancelled {
        Finish::Cancelled
    } else {
        Finish::Failed
    }
}
fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file() && !m.file_type().is_symlink() && m.len() <= 32768,
        "unsafe environment record"
    );
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn binding(grant: &str) -> Binding {
        Binding {
            owner: fintether_protocol::Principal {
                tenant_id: "tenant".into(),
                issuer: "local".into(),
                subject: "owner".into(),
            },
            device_id: "device".into(),
            client_id: "https://client.example/client.json".into(),
            grant_id: grant.into(),
        }
    }
    pub(super) fn call(binding: Binding, operation: Operation) -> Call {
        Call {
            request_id: uuid::Uuid::new_v4().to_string(),
            binding,
            operation,
            expires_at: now_ms() + 9000,
        }
    }
    fn configure(path: &Path, recipes: Vec<&str>) {
        fs::write(
            path,
            serde_json::to_vec(
                &json!({"allowed_recipes":recipes,"allow_account_permissions":true}),
            )
            .unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    pub(super) fn setup() -> (tempfile::TempDir, Service, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let policy = t.path().join("policy.json");
        configure(&policy, vec!["python", "node", "python-pptx", "node-pptx"]);
        let service = Service::open(t.path(), policy.clone(), None).unwrap();
        (t, service, policy)
    }
    pub(super) fn value(service: &Service, operation: Operation) -> Value {
        let r = service.handle(&call(binding("grant-a"), operation));
        assert!(r.error_code.is_none(), "{:?}", r.error_code);
        r.value.unwrap()
    }
    #[tokio::test]
    async fn equivalent_policy_formatting_preserves_the_plan_and_old_recipe_plans_are_refused() {
        let (_temp, s, path) = setup();
        let before = policy(&path).unwrap().1;
        let data: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        fs::write(&path, serde_json::to_vec_pretty(&data).unwrap()).unwrap();
        assert_eq!(before, policy(&path).unwrap().1);
        let w = value(
            &s,
            Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        );
        let p = value(
            &s,
            Operation::Plan {
                workspace_id: w["workspace_id"].as_str().unwrap().into(),
                recipe_id: "python".into(),
            },
        );
        let mut old: SavedPlan = serde_json::from_value(p).unwrap();
        old.plan.recipe_version = "older-implementation".into();
        old.plan_digest = digest(&old.plan);
        old.plan_id = old.plan_digest.clone();
        write_json(
            &s.0.root.join("tmp"),
            &s.0.root.join("plans").join(&old.plan_id),
            &old,
        )
        .unwrap();
        let result = s.handle(&call(
            binding("grant-a"),
            Operation::Prepare {
                plan_id: old.plan_id,
                plan_digest: old.plan_digest,
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        ));
        assert_eq!(result.error_code.as_deref(), Some("plan_recipe_changed"));
        assert!(s.0.active.lock().is_empty());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn environment_policy_refuses_symlinks_and_shared_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (temp, s, path) = setup();
        let link = temp.path().join("policy-link");
        symlink(&path, &link).unwrap();
        assert!(policy(&link).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(policy(&path).is_err());
        drop(s);
    }
    #[tokio::test]
    async fn planning_is_bound_to_workspace_and_policy_and_never_installs() {
        let (_temp, s, policy) = setup();
        let key = uuid::Uuid::new_v4().to_string();
        let w = value(
            &s,
            Operation::CreateWorkspace {
                idempotency_key: key.clone(),
            },
        );
        assert_eq!(
            w,
            value(
                &s,
                Operation::CreateWorkspace {
                    idempotency_key: key
                }
            )
        );
        let workspace = w["workspace_id"].as_str().unwrap().to_owned();
        let p = value(
            &s,
            Operation::Plan {
                workspace_id: workspace.clone(),
                recipe_id: "python-pptx".into(),
            },
        );
        assert_eq!(
            fs::read_dir(s.0.root.join("runtimes/v1")).unwrap().count(),
            0
        );
        let foreign = s.handle(&call(
            binding("grant-b"),
            Operation::Plan {
                workspace_id: workspace,
                recipe_id: "python-pptx".into(),
            },
        ));
        assert!(foreign.error_code.unwrap().contains("workspace_denied"));
        configure(&policy, vec!["node"]);
        let denied = s.handle(&call(
            binding("grant-a"),
            Operation::Prepare {
                plan_id: p["plan_id"].as_str().unwrap().into(),
                plan_digest: p["plan_digest"].as_str().unwrap().into(),
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        ));
        assert!(denied.error_code.unwrap().contains("policy_changed"));
        assert!(s.0.active.lock().is_empty());
    }
    #[tokio::test]
    async fn leases_bind_the_whole_authority_and_expire_without_gateway() {
        let (_temp, s, _) = setup();
        let (cancel, mut rx) = watch::channel(false);
        let (_, policy_digest) = policy(&s.0.policy).unwrap();
        let id = "a".repeat(64);
        let plan = "b".repeat(64);
        s.0.active.lock().insert(
            id.clone(),
            Active {
                cancel,
                binding: binding("grant-a"),
                plan_digest: plan.clone(),
                lease: now_ms() + 10,
                policy_digest,
                hard_expiry: i64::MAX,
            },
        );
        assert!(s
            .lease(Lease {
                binding: binding("grant-b"),
                preparation_id: id.clone(),
                plan_digest: plan.clone(),
                valid_until: now_ms() + 10_000
            })
            .is_err());
        tokio::time::timeout(std::time::Duration::from_secs(3), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(*rx.borrow());
    }
    #[tokio::test]
    async fn another_grant_cannot_read_or_cancel_a_job() {
        let (_temp, s, _) = setup();
        let id = "a".repeat(64);
        let (cancel, rx) = watch::channel(false);
        let j = Job {
            binding: binding("grant-a"),
            preparation_id: id.clone(),
            plan_digest: "b".repeat(64),
            plan_id: "b".repeat(64),
            state: "running".into(),
            stage: "queued".into(),
            updated_at: now_ms(),
            environment_id: None,
            error_code: None,
            diagnostic: None,
            logs: vec!["private log".into()],
            verification: None,
            logs_truncated: false,
        };
        s.save_job(&j).unwrap();
        s.0.active.lock().insert(
            id.clone(),
            Active {
                cancel,
                binding: j.binding.clone(),
                plan_digest: j.plan_digest.clone(),
                lease: now_ms() + wire::LEASE_MS,
                hard_expiry: i64::MAX,
                policy_digest: policy(&s.0.policy).unwrap().1,
            },
        );
        for operation in [
            Operation::Get {
                preparation_id: id.clone(),
            },
            Operation::Cancel { preparation_id: id },
        ] {
            let r = s.handle(&call(binding("grant-b"), operation));
            assert!(r.error_code.unwrap().contains("preparation_denied"));
            assert!(r.value.is_none());
            assert!(!*rx.borrow());
        }
    }
    #[tokio::test]
    async fn changed_local_policy_cancels_an_already_leased_job() {
        let (_temp, s, path) = setup();
        let (cancel, mut rx) = watch::channel(false);
        s.0.active.lock().insert(
            "a".repeat(64),
            Active {
                cancel,
                binding: binding("grant-a"),
                plan_digest: "b".repeat(64),
                lease: now_ms() + wire::LEASE_MS,
                hard_expiry: i64::MAX,
                policy_digest: policy(&path).unwrap().1,
            },
        );
        configure(&path, vec!["node"]);
        tokio::time::timeout(std::time::Duration::from_secs(3), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(*rx.borrow());
    }
    #[tokio::test]
    async fn a_slightly_fast_gateway_can_renew_and_a_long_lease_cannot() {
        let (_temp, s, _) = setup();
        let id = "d".repeat(64);
        let plan = "e".repeat(64);
        let (cancel, _rx) = watch::channel(false);
        let (_, policy_digest) = policy(&s.0.policy).unwrap();
        s.0.active.lock().insert(
            id.clone(),
            Active {
                cancel,
                binding: binding("grant-a"),
                plan_digest: plan.clone(),
                lease: now_ms() + 10,
                policy_digest,
                hard_expiry: i64::MAX,
            },
        );
        let until = now_ms() + wire::LEASE_MS + 1_500;
        s.lease(Lease {
            binding: binding("grant-a"),
            preparation_id: id.clone(),
            plan_digest: plan.clone(),
            valid_until: until,
        })
        .unwrap();
        assert_eq!(s.0.active.lock().get(&id).unwrap().lease, until);
        let too_far = now_ms() + wire::LEASE_MS + wire::LEASE_SKEW_MS + 5_000;
        assert!(s
            .lease(Lease {
                binding: binding("grant-a"),
                preparation_id: id.clone(),
                plan_digest: plan,
                valid_until: too_far,
            })
            .is_err());
        assert_eq!(s.0.active.lock().get(&id).unwrap().lease, until);
    }
    #[tokio::test]
    async fn leftover_non_job_files_do_not_block_startup() {
        let (temp, s, policy) = setup();
        fs::write(s.0.root.join("jobs").join(".tmp-crash"), b"not-json").unwrap();
        drop(s);
        assert!(Service::open(temp.path(), policy, None).is_ok());
    }
    #[tokio::test]
    async fn missing_and_foreign_preparations_use_the_same_error() {
        let (_temp, s, _) = setup();
        let id = "c".repeat(64);
        let missing = s.handle(&call(
            binding("grant-a"),
            Operation::Get {
                preparation_id: id.clone(),
            },
        ));
        s.save_job(&Job {
            binding: binding("grant-a"),
            preparation_id: id.clone(),
            plan_digest: "b".repeat(64),
            plan_id: "b".repeat(64),
            state: "failed".into(),
            stage: "failed".into(),
            updated_at: 1,
            environment_id: None,
            error_code: Some("preparation_failed".into()),
            diagnostic: None,
            logs: vec!["secret".into()],
            verification: None,
            logs_truncated: false,
        })
        .unwrap();
        let foreign = s.handle(&call(
            binding("grant-b"),
            Operation::Get { preparation_id: id },
        ));
        assert_eq!(missing.error_code.as_deref(), Some("preparation_denied"));
        assert_eq!(foreign.error_code, missing.error_code);
        assert!(foreign.value.is_none());
    }
    #[tokio::test]
    async fn one_grant_cannot_fill_another_grants_workspace_cap() {
        let (_temp, s, _) = setup();
        for _ in 0..WORKSPACES_PER_BINDING {
            value(
                &s,
                Operation::CreateWorkspace {
                    idempotency_key: uuid::Uuid::new_v4().to_string(),
                },
            );
        }
        let other = s.handle(&call(
            binding("grant-b"),
            Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        ));
        assert!(other.error_code.is_none(), "{:?}", other.error_code);
        let full = s.handle(&call(
            binding("grant-a"),
            Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        ));
        assert_eq!(full.error_code.as_deref(), Some("workspace_limit"));
    }
    #[tokio::test]
    async fn discovery_pages_ready_environments_instead_of_failing() {
        let (_temp, s, _) = setup();
        for n in 1..=(DISCOVERY_READY_LIMIT as u32 + 1) {
            let id = format!("{n:064x}");
            let snap = s.0.root.join("snapshots").join(&id);
            fs::create_dir_all(&snap).unwrap();
            fs::write(snap.join("verified.json"), b"{}").unwrap();
            s.save_job(&Job {
                binding: binding("grant-a"),
                preparation_id: id.clone(),
                plan_digest: "b".repeat(64),
                plan_id: "b".repeat(64),
                state: "ready".into(),
                stage: "ready".into(),
                updated_at: n as i64,
                environment_id: Some(id),
                error_code: None,
                diagnostic: None,
                logs: vec![],
                verification: None,
                logs_truncated: false,
            })
            .unwrap();
        }
        let found = value(&s, Operation::Discover {});
        assert_eq!(found["environments_truncated"], json!(true));
        assert_eq!(
            found["environments"].as_array().unwrap().len(),
            DISCOVERY_READY_LIMIT
        );
        assert_eq!(
            found["environments"][0]["verified_at"],
            json!(DISCOVERY_READY_LIMIT as i64 + 1)
        );
    }
    #[tokio::test]
    async fn discovery_bounds_serialized_replies_with_verification_data() {
        let (_temp, s, _) = setup();
        for n in 1..=DISCOVERY_READY_LIMIT {
            let id = format!("{n:064x}");
            let snap = s.0.root.join("snapshots").join(&id);
            fs::create_dir(&snap).unwrap();
            fs::write(snap.join("verified.json"), b"{}").unwrap();
            s.save_job(&Job {
                binding: binding("grant-a"),
                preparation_id: id.clone(),
                plan_digest: "b".repeat(64),
                plan_id: "b".repeat(64),
                state: "ready".into(),
                stage: "ready".into(),
                updated_at: n as i64,
                environment_id: Some(id),
                error_code: None,
                diagnostic: None,
                logs: vec![],
                verification: Some(json!({
                    "recipe_id":"python-pptx", "language":"python",
                    "runtime_version":"3.13.18", "dependency_lock_digest":"a".repeat(64),
                    "presentation_generation":true, "rendering":false,
                    "artifact_probe":{
                        "media_type":"application/vnd.openxmlformats-officedocument.presentationml.presentation",
                        "bytes":28103, "sha256":"c".repeat(64)
                    },
                    "protection":"os_account_permissions"
                })),
                logs_truncated: false,
            }).unwrap();
        }
        let request = call(binding("grant-a"), Operation::Discover {});
        let reply = s.handle(&request);
        assert!(reply.matches(&request));
        assert!(reply.error_code.is_none());
        let found = reply.value.unwrap();
        let environments = found["environments"].as_array().unwrap();
        assert_eq!(found["environments_truncated"], json!(true));
        assert!(!environments.is_empty());
        assert!(environments.len() < DISCOVERY_READY_LIMIT);
        for (offset, environment) in environments.iter().enumerate() {
            assert_eq!(
                environment["verified_at"],
                json!(DISCOVERY_READY_LIMIT - offset)
            );
            assert!(environment["verification"]["artifact_probe"].is_object());
        }

        // One record alone can exceed the budget, including UTF-8 and escapes.
        for mut job in s.stored_jobs().unwrap() {
            job.verification = Some(json!({"text":"验证\"\\\n".repeat(1000)}));
            s.save_job(&job).unwrap();
        }
        let request = call(binding("grant-a"), Operation::Discover {});
        let reply = s.handle(&request);
        assert!(reply.matches(&request));
        assert_eq!(reply.value.as_ref().unwrap()["environments"], json!([]));
        assert_eq!(reply.value.unwrap()["environments_truncated"], json!(true));
    }
    fn write_policy(path: &Path, policy: Value) {
        fs::write(path, serde_json::to_vec(&policy).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    #[tokio::test]
    async fn guarded_or_unknown_isolation_modes_refuse_startup_without_fallback() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("policy.json");
        write_policy(
            &path,
            json!({"allowed_recipes":["python"],"allow_guarded_workspace":false,"isolation_mode":"finsafe"}),
        );
        let error = policy(&path).err().unwrap();
        assert!(
            error.to_string().contains("allow_guarded_workspace"),
            "{}",
            error
        );
        write_policy(
            &path,
            json!({"allowed_recipes":["python"],"allow_guarded_workspace":true,"isolation_mode":"finsafe"}),
        );
        let error = Service::open(t.path(), path.clone(), None).err().unwrap();
        // Windows refuses the OS before it can ask for a FinSafe CLI.
        #[cfg(windows)]
        assert!(
            error.to_string().contains("guarded_platform_unsupported"),
            "{error}"
        );
        #[cfg(not(windows))]
        assert_eq!(error.to_string(), GUARDED_REQUIRES_INVOKER);
        for (mode, expected) in [
            (json!("sandbox"), ISOLATION_MODE_UNKNOWN),
            (json!("FinSafe"), ISOLATION_MODE_UNKNOWN),
        ] {
            write_policy(
                &path,
                json!({"allowed_recipes":["python"],"allow_account_permissions":true,"isolation_mode":mode}),
            );
            let error = policy(&path).err().unwrap();
            assert_eq!(error.to_string(), expected, "{mode}");
        }
        write_policy(
            &path,
            json!({"allowed_recipes":["python"],"allow_account_permissions":true,"isolation_mode":""}),
        );
        assert!(Service::open(t.path(), path.clone(), None).is_ok());
        write_policy(
            &path,
            json!({"allowed_recipes":["python"],"allow_account_permissions":true,"isolation_mode":{"mode":"finsafe"}}),
        );
        assert!(Service::open(t.path(), path.clone(), None).is_err());
        // Selecting account-permission execution still needs the owner acknowledgement.
        write_policy(
            &path,
            json!({"allowed_recipes":["python"],"allow_account_permissions":false,"isolation_mode":"os_account_permissions"}),
        );
        assert!(Service::open(t.path(), path, None).is_err());
    }
    #[tokio::test]
    async fn explicit_account_mode_keeps_the_policy_digest() {
        let (_temp, _s, path) = setup();
        let omitted = policy(&path).unwrap().1;
        write_policy(
            &path,
            json!({"allowed_recipes":["python","node","python-pptx","node-pptx"],"allow_account_permissions":true,"isolation_mode":"os_account_permissions"}),
        );
        assert_eq!(policy(&path).unwrap().1, omitted);
    }
    #[tokio::test]
    async fn guarded_selection_after_startup_denies_admission() {
        let (_temp, s, path) = setup();
        write_policy(
            &path,
            json!({"allowed_recipes":["python"],"allow_guarded_workspace":false,"isolation_mode":"finsafe"}),
        );
        for operation in [
            Operation::Discover {},
            Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        ] {
            let reply = s.handle(&call(binding("grant-a"), operation));
            assert!(reply.value.is_none());
            assert_eq!(
                reply.error_code.as_deref(),
                Some("environment_policy_denied")
            );
        }
        assert!(s.stored_jobs().unwrap().is_empty());
    }
    #[test]
    fn guarded_policy_requires_finsafe_invoker_at_open() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("policy.json");
        write_policy(
            &path,
            json!({
                "allowed_recipes":["python"],
                "allow_guarded_workspace":true,
                "isolation_mode":"finsafe"
            }),
        );
        let err = Service::open(t.path(), path, None).err().unwrap();
        #[cfg(windows)]
        assert!(
            err.to_string().contains("guarded_platform_unsupported"),
            "{err}"
        );
        #[cfg(not(windows))]
        assert_eq!(err.to_string(), GUARDED_REQUIRES_INVOKER);
    }

    #[derive(Clone)]
    struct StubFinSafeInvoker {
        policy_dir: PathBuf,
    }

    #[async_trait::async_trait]
    impl crate::finsafe::FinSafeInvoker for StubFinSafeInvoker {
        async fn run(
            &self,
            req: crate::finsafe::FinSafeRunRequest,
            _cancel: tokio::sync::watch::Receiver<bool>,
        ) -> anyhow::Result<crate::finsafe::RunOutputV1> {
            let mut cmd = tokio::process::Command::new(&req.program);
            cmd.args(&req.argv);
            if let Some(cwd) = req.cwd.as_ref() {
                cmd.current_dir(cwd);
            }
            cmd.stdin(std::process::Stdio::null());
            let out = cmd.output().await?;
            Ok(crate::finsafe::RunOutputV1 {
                exit_code: out.status.code().unwrap_or(1),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                inner: Some(crate::finsafe::RunOutputInner {
                    exit_code: out.status.code().unwrap_or(1),
                    stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                }),
                ..Default::default()
            })
        }

        async fn spawn_stdio(
            &self,
            _req: crate::finsafe::FinSafeRunRequest,
        ) -> anyhow::Result<crate::finsafe::FinSafeStdioChild> {
            anyhow::bail!("spawn_stdio not used in environment tests")
        }
    }

    impl crate::finsafe::FinSafePolicyMaterializer for StubFinSafeInvoker {
        fn materialize_policy(
            &self,
            req: &crate::finsafe::FinSafeRunRequest,
        ) -> anyhow::Result<(PathBuf, String)> {
            crate::finsafe::write_policy_file(&self.policy_dir, &req.policy_name, &req.policy)
        }
    }

    #[tokio::test]
    async fn guarded_prepare_admits_with_stub_invoker() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("policy.json");
        write_policy(
            &path,
            json!({
                "allowed_recipes":["python"],
                "allow_guarded_workspace":true,
                "isolation_mode":"finsafe"
            }),
        );
        let invoker = Arc::new(StubFinSafeInvoker {
            policy_dir: t.path().join("finsafe-policies"),
        });
        if cfg!(windows) {
            let err = Service::open(t.path(), path.clone(), Some(invoker.clone()))
                .err()
                .unwrap();
            assert!(err.to_string().contains("guarded_platform_unsupported"));
            return;
        }
        let s = Service::open(t.path(), path, Some(invoker)).unwrap();
        assert!(s.guarded_workspace_runs());
        assert_eq!(
            s.isolation_report()["preparation_execution_backend"],
            "finsafe"
        );
        let w = value(
            &s,
            Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        );
        let p = value(
            &s,
            Operation::Plan {
                workspace_id: w["workspace_id"].as_str().unwrap().into(),
                recipe_id: "python".into(),
            },
        );
        let prepare = s.handle(&call(
            binding("grant-a"),
            Operation::Prepare {
                plan_id: p["plan_id"].as_str().unwrap().into(),
                plan_digest: p["plan_digest"].as_str().unwrap().into(),
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        ));
        assert!(prepare.error_code.is_none(), "{:?}", prepare.error_code);
        assert_eq!(prepare.value.as_ref().unwrap()["state"], "running");
    }

    #[tokio::test]
    async fn discovery_reports_the_effective_account_mode_and_unsupported_guard() {
        let (_temp, s, _) = setup();
        let found = value(&s, Operation::Discover {});
        let isolation = &found["isolation"];
        assert_eq!(found["protection"], json!(ACCOUNT_PERMISSIONS_MODE));
        assert_eq!(isolation["effective_mode"], found["protection"]);
        assert_eq!(isolation["selected_mode"], isolation["effective_mode"]);
        assert_eq!(isolation["execution_backend"], json!("builtin"));
        assert_eq!(isolation["os_sandbox"], json!(false));
        assert_eq!(
            isolation["supported_modes"],
            json!([ACCOUNT_PERMISSIONS_MODE])
        );
        assert_eq!(
            isolation["unsupported_modes"][0]["mode"],
            json!(GUARDED_MODE)
        );
    }

    #[tokio::test]
    async fn guarded_discovery_reports_finsafe_execution() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("policy.json");
        write_policy(
            &path,
            json!({
                "allowed_recipes":["python"],
                "allow_guarded_workspace":true,
                "isolation_mode":"finsafe"
            }),
        );
        let invoker = Arc::new(StubFinSafeInvoker {
            policy_dir: t.path().join("finsafe-policies"),
        });
        if cfg!(windows) {
            let err = Service::open(t.path(), path.clone(), Some(invoker.clone()))
                .err()
                .unwrap();
            assert!(err.to_string().contains("guarded_platform_unsupported"));
            return;
        }
        let s = Service::open(t.path(), path, Some(invoker)).unwrap();
        let found = value(&s, Operation::Discover {});
        assert_eq!(found["protection"], json!(GUARDED_MODE));
        let isolation = &found["isolation"];
        assert_eq!(isolation["effective_mode"], json!(GUARDED_MODE));
        assert_eq!(isolation["execution_backend"], json!("finsafe"));
        assert_eq!(isolation["os_sandbox"], json!(true));
        assert_eq!(
            isolation["supported_modes"],
            json!([ACCOUNT_PERMISSIONS_MODE, GUARDED_MODE])
        );
        assert_eq!(isolation["unsupported_modes"], json!([]));
        assert_eq!(isolation["guarded_task_network"], json!("none"));
        assert_eq!(isolation["windows_guarded_status"], json!("unverified"));
    }

    /// A line that mentions sandboxing must say what is *not* provided.
    fn sandbox_wording_problems(name: &str, text: &str) -> Vec<String> {
        const NEGATIONS: [&str; 7] = [
            "not ",
            "no ",
            "never",
            "unsupported",
            "deferred",
            "n't",
            "false",
        ];
        text.lines()
            .filter(|line| line.to_lowercase().contains("sandbox"))
            .filter(|line| {
                let lower = line.to_lowercase();
                lower.contains("hardened sandbox") && !lower.contains("not")
                    || !NEGATIONS.iter().any(|n| lower.contains(n))
            })
            .map(|line| format!("{name}: {line}"))
            .collect()
    }
    #[test]
    fn operator_text_and_docs_never_call_account_execution_a_sandbox() {
        let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs");
        let mut problems = sandbox_wording_problems("banner", ISOLATION_BANNER);
        problems.extend(sandbox_wording_problems(
            "guarded_banner",
            GUARDED_ISOLATION_BANNER,
        ));
        for doc in [
            "workspace-execution.md",
            "environment-preparation.md",
            "design/2026-12-04_workspace-execution-isolation-modes.md",
        ] {
            let path = docs.join(doc);
            if !path.is_file() {
                continue;
            }
            let text = fs::read_to_string(path).unwrap();
            problems.extend(sandbox_wording_problems(doc, &text));
        }
        assert!(problems.is_empty(), "{problems:#?}");
        assert!(ISOLATION_BANNER.contains("not an OS sandbox"));
    }
    #[tokio::test]
    async fn expired_unused_plans_are_reclaimed_before_the_quota() {
        let (_temp, s, _) = setup();
        let workspace = value(
            &s,
            Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        );
        let operation = Operation::Plan {
            workspace_id: workspace["workspace_id"].as_str().unwrap().into(),
            recipe_id: "python".into(),
        };
        let initial: SavedPlan = serde_json::from_value(value(&s, operation.clone())).unwrap();
        fs::remove_file(s.0.root.join("plans").join(&initial.plan_id)).unwrap();
        for n in 0..PLANS_PER_BINDING {
            let mut saved = initial.clone();
            saved.plan.expires_at = n as i64;
            saved.plan_id = digest(&saved.plan);
            saved.plan_digest = saved.plan_id.clone();
            write_json(
                &s.0.root.join("tmp"),
                &s.0.root.join("plans").join(&saved.plan_id),
                &saved,
            )
            .unwrap();
        }
        let fresh = value(&s, operation.clone());
        assert!(fresh["plan"]["expires_at"].as_i64().unwrap() > now_ms());
        assert_eq!(fs::read_dir(s.0.root.join("plans")).unwrap().count(), 1);

        // Live plans still enforce the same per-binding quota.
        for n in 0..PLANS_PER_BINDING {
            let mut saved = initial.clone();
            saved.plan.expires_at = now_ms() + 1_000_000 + n as i64;
            saved.plan_id = digest(&saved.plan);
            saved.plan_digest = saved.plan_id.clone();
            write_json(
                &s.0.root.join("tmp"),
                &s.0.root.join("plans").join(&saved.plan_id),
                &saved,
            )
            .unwrap();
        }
        fs::remove_file(
            s.0.root
                .join("plans")
                .join(fresh["plan_id"].as_str().unwrap()),
        )
        .unwrap();
        let reply = s.handle(&call(binding("grant-a"), operation));
        assert_eq!(reply.error_code.as_deref(), Some("plan_limit"));
    }
    #[tokio::test]
    async fn plan_reclamation_preserves_job_retries_and_other_bindings() {
        let (_temp, s, _) = setup();
        let workspace = value(
            &s,
            Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        );
        let operation = Operation::Plan {
            workspace_id: workspace["workspace_id"].as_str().unwrap().into(),
            recipe_id: "python".into(),
        };
        let initial: SavedPlan = serde_json::from_value(value(&s, operation.clone())).unwrap();
        let mut foreign = initial.clone();
        foreign.plan.binding = binding("grant-b");
        foreign.plan.expires_at = 0;
        foreign.plan_id = digest(&foreign.plan);
        foreign.plan_digest = foreign.plan_id.clone();
        let foreign_path = s.0.root.join("plans").join(&foreign.plan_id);
        write_json(&s.0.root.join("tmp"), &foreign_path, &foreign).unwrap();

        let mut retained = Vec::new();
        for (n, state) in ["running", "ready", "failed", "cancelled", "interrupted"]
            .into_iter()
            .cycle()
            .take(JOBS_PER_BINDING)
            .enumerate()
        {
            let mut saved = initial.clone();
            saved.plan.expires_at = n as i64;
            saved.plan_id = digest(&saved.plan);
            saved.plan_digest = saved.plan_id.clone();
            let path = s.0.root.join("plans").join(&saved.plan_id);
            write_json(&s.0.root.join("tmp"), &path, &saved).unwrap();
            let key = uuid::Uuid::new_v4().to_string();
            let id = digest(&(&saved.plan.binding, "prepare", &key));
            let job = Job {
                binding: saved.plan.binding.clone(),
                preparation_id: id.clone(),
                plan_digest: saved.plan_digest.clone(),
                plan_id: saved.plan_id.clone(),
                state: state.into(),
                stage: state.into(),
                updated_at: n as i64,
                environment_id: None,
                error_code: None,
                diagnostic: None,
                logs: vec![],
                verification: None,
                logs_truncated: false,
            };
            s.save_job(&job).unwrap();
            let prepare = Operation::Prepare {
                plan_id: saved.plan_id,
                plan_digest: saved.plan_digest,
                idempotency_key: key,
            };
            retained.push((path, prepare, id));
        }
        // A full set of retained expired plans cannot exhaust the live quota.
        value(&s, operation);
        for (path, prepare, id) in retained {
            assert!(path.is_file());
            assert_eq!(value(&s, prepare.clone())["preparation_id"], json!(id));
            // Expiry still prevents starting a new job from the retained plan.
            let Operation::Prepare {
                plan_id,
                plan_digest,
                ..
            } = prepare
            else {
                unreachable!()
            };
            let denied = s.handle(&call(
                binding("grant-a"),
                Operation::Prepare {
                    plan_id,
                    plan_digest,
                    idempotency_key: uuid::Uuid::new_v4().to_string(),
                },
            ));
            assert_eq!(
                denied.error_code.as_deref(),
                Some("plan_expired_or_policy_changed")
            );
        }
        let after: SavedPlan = read_json(&foreign_path).unwrap();
        assert_eq!(after.plan_digest, foreign.plan_digest);
        assert!(s.0.root.join("plans").join(initial.plan_id).is_file());
    }
    #[tokio::test]
    async fn failed_jobs_are_reclaimed_for_the_same_grant_only() {
        let (_temp, s, _) = setup();
        for n in 0..JOBS_PER_BINDING as u32 {
            let id = format!("{:064x}", n + 1);
            s.save_job(&Job {
                binding: binding("grant-a"),
                preparation_id: id,
                plan_digest: "b".repeat(64),
                plan_id: "b".repeat(64),
                state: "failed".into(),
                stage: "failed".into(),
                updated_at: n as i64,
                environment_id: None,
                error_code: Some("preparation_failed".into()),
                diagnostic: None,
                logs: vec![],
                verification: None,
                logs_truncated: false,
            })
            .unwrap();
        }
        s.make_room_for_job(&binding("grant-a")).unwrap();
        let left = s.stored_jobs().unwrap();
        assert_eq!(left.len(), JOBS_PER_BINDING - 1);
        assert!(left.iter().all(|job| job.updated_at != 0));
        for n in 0..JOBS_PER_BINDING as u32 {
            let id = format!("{:064x}", 100 + n);
            s.save_job(&Job {
                binding: binding("grant-b"),
                preparation_id: id,
                plan_digest: "b".repeat(64),
                plan_id: "b".repeat(64),
                state: "ready".into(),
                stage: "ready".into(),
                updated_at: n as i64,
                environment_id: None,
                error_code: None,
                diagnostic: None,
                logs: vec![],
                verification: None,
                logs_truncated: false,
            })
            .unwrap();
        }
        assert!(s.make_room_for_job(&binding("grant-b")).is_err());
        assert_eq!(
            s.stored_jobs()
                .unwrap()
                .into_iter()
                .filter(|job| job.binding == binding("grant-b"))
                .count(),
            JOBS_PER_BINDING
        );
    }
    #[test]
    fn preparation_error_code_classifies_finsafe_failures() {
        let invoke = anyhow::anyhow!("finsafe_invoke_failed: transport");
        assert_eq!(
            execution_trace::preparation_error_code(&invoke),
            "finsafe_invoke_failed"
        );
        let platform = anyhow::anyhow!("{GUARDED_PLATFORM_UNSUPPORTED}");
        assert_eq!(
            execution_trace::preparation_error_code(&platform),
            "guarded_platform_unsupported"
        );
        let policy = anyhow::anyhow!("finsafe policy materialize failed");
        assert_eq!(
            execution_trace::preparation_error_code(&policy),
            "finsafe_policy_failed"
        );
    }

    #[tokio::test]
    async fn subprocess_trace_merges_into_verification() {
        use crate::declared_tools::process::ExecResult;
        let trace = execution_trace::shared_subprocess_trace();
        let base = json!({"recipe_id":"python"});
        let empty = execution_trace::finalize_verification(&trace, base.clone());
        assert_eq!(empty["recipe_id"], "python");
        assert!(empty.get("subprocess_execution").is_none());
        let token = "--token=abcDEFGHIJKLMNOP123456";
        let argument = "unique-argument-text-zz";
        let result = ExecResult {
            exit_code: 0,
            timed_out: false,
            duration_ms: 1,
            output_bytes: 0,
            resolved_command: format!("/usr/bin/python3 -V {token} {argument} extra"),
            program: "/usr/bin/python3".into(),
            arg_count: 4,
            value: json!({"__fintether_exec":{
                "execution_backend":"finsafe",
                "exit_code":0,
                "resolved_command": format!("finsafe run /usr/bin/python3 -V {token} {argument}")
            }}),
        };
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("policy.json");
        write_policy(
            &path,
            json!({"allowed_recipes":["python"],"allow_account_permissions":true}),
        );
        let s = Service::open(t.path(), path, None).unwrap();
        execution_trace::record_shared_command(&trace, &s, "recipe_command", &result);
        let merged = execution_trace::finalize_verification(
            &trace,
            json!({"recipe_id":"python","protection":s.protection_label()}),
        );
        let steps = merged["subprocess_execution"]
            .as_array()
            .expect("subprocess_execution");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0]["finsafe_wrapped"], json!(true));
        assert_eq!(steps[0]["execution"]["execution_backend"], json!("finsafe"));
        assert_eq!(steps[0]["execution"]["program"], json!("python3"));
        assert_eq!(steps[0]["execution"]["arg_count"], json!(4));
        assert!(steps[0]["execution"].get("resolved_command").is_none());
        let recorded = merged.to_string();
        assert!(!recorded.contains(token), "{recorded}");
        assert!(!recorded.contains(argument), "{recorded}");
        assert!(!recorded.contains("python3 -V"), "{recorded}");
        for i in 0..40 {
            execution_trace::record_shared_command(
                &trace,
                &s,
                "recipe_command",
                &ExecResult {
                    exit_code: 0,
                    timed_out: false,
                    duration_ms: 1,
                    output_bytes: 0,
                    resolved_command: format!(
                        "npm ci --cache /very/long/path/{i} {} {token}",
                        "x".repeat(400)
                    ),
                    program: "/usr/bin/npm".into(),
                    arg_count: 4,
                    value: json!({"__fintether_exec":{"execution_backend":"finsafe","exit_code":0,"resolved_command":format!("{} {token}", "y".repeat(500))}}),
                },
            );
        }
        let merged =
            execution_trace::finalize_verification(&trace, json!({"recipe_id":"node-pptx"}));
        let reply = json!({
            "preparation_id": "p",
            "state": "ready",
            "logs": vec!["l".repeat(240); 8],
            "verification": merged,
        });
        let bytes = serde_json::to_vec(&reply).unwrap();
        assert!(
            bytes.len() <= 10_000,
            "environment reply {} bytes",
            bytes.len()
        );
        assert_eq!(merged["subprocess_execution"].as_array().unwrap().len(), 12);
        assert!(merged["subprocess_execution_omitted"].as_u64().unwrap() >= 1);
        let recorded = serde_json::to_string(&merged).unwrap();
        assert!(!recorded.contains(token), "{recorded}");
        assert!(!recorded.contains(&"y".repeat(80)), "{recorded}");
        assert!(!recorded.contains("resolved_command"), "{recorded}");
        assert_eq!(
            merged["subprocess_execution"][1]["execution"]["program"],
            json!("npm")
        );
    }

    #[test]
    fn a_published_snapshot_stays_ready_if_cancellation_arrives_late() {
        assert!(matches!(classify_finish(true, false, true), Finish::Ready));
        assert!(matches!(
            classify_finish(false, false, true),
            Finish::Cancelled
        ));
        assert!(matches!(
            classify_finish(false, true, true),
            Finish::TimedOut
        ));
        assert!(matches!(
            classify_finish(false, false, false),
            Finish::Failed
        ));
    }
}
