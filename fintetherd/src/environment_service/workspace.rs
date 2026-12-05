//! Versioned source and asynchronous actions. Remote paths never select executables.
use super::*;
use crate::declared_tools::{
    config::{EnvPair, ToolDecl, ToolKind},
    process::run_command_tool,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use fintether_protocol::workspace::{self as api, File as ManifestFile, Operation as Op, Run};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};

const MAX_STORAGE: u64 = 64 * 1024 * 1024;
const MAX_REVISIONS: usize = 32;
const MAX_CONTENTS: usize = 512;
const MAX_EXECUTIONS: usize = 64;
const LOG_LIMIT: usize = 128 * 1024;

/// Explicit owner consent for code changing throughout a task, separate from
/// recipe installation consent and the OAuth scopes. No default authorization.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authorization {
    binding: Binding,
    workspace_id: String,
    environment_ids: Vec<String>,
    expires_at: i64,
    max_timeout_seconds: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecutionPolicy {
    authorizations: Vec<Authorization>,
    #[serde(default)]
    profiles: Vec<Profile>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    profile_id: String,
    description: String,
    #[serde(default)]
    environment: std::collections::BTreeMap<String, String>,
    actions: Vec<Action>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    name: String,
    steps: Vec<Step>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    program: Program,
    args: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
enum Program {
    Installed { path: PathBuf, sha256: String },
    Workspace { path: String },
}
impl ExecutionPolicy {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.authorizations.len() <= 32 && self.profiles.len() <= 16,
            "execution_policy_limit"
        );
        for a in &self.authorizations {
            ensure!(
                wire::identifier(&a.workspace_id)
                    && !a.environment_ids.is_empty()
                    && a.environment_ids.len() <= 16
                    && a.environment_ids.iter().all(|s| wire::identifier(s))
                    && (1..=600).contains(&a.max_timeout_seconds),
                "invalid_execution_authorization"
            );
        }
        let mut ids = HashSet::new();
        for p in &self.profiles {
            ensure!(
                p.environment.len() <= 16
                    && p.environment.iter().all(|(key, value)| !key.is_empty()
                        && key.len() <= 128
                        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && value.len() <= 2048
                        && !value.contains('\0')),
                "invalid_profile_environment"
            );
            ensure!(
                ids.insert(&p.profile_id)
                    && !p.profile_id.is_empty()
                    && p.profile_id.len() <= 64
                    && p.description.len() <= 240
                    && !p.actions.is_empty()
                    && p.actions.len() <= 8,
                "invalid_profile"
            );
            let mut actions = HashSet::new();
            for a in &p.actions {
                ensure!(
                    actions.insert(&a.name)
                        && !a.name.is_empty()
                        && a.name.len() <= 64
                        && !a.steps.is_empty()
                        && a.steps.len() <= 8,
                    "invalid_profile_action"
                );
                for s in &a.steps {
                    ensure!(
                        s.args.len() <= 64
                            && s.args.iter().map(|v| v.len()).sum::<usize>() <= 4096
                            && s.args.iter().all(|v| !v.contains('\0')),
                        "invalid_profile_arguments"
                    );
                    match &s.program {
                        Program::Installed { path, sha256 } => ensure!(
                            path.is_absolute() && wire::identifier(sha256),
                            "invalid_profile_program"
                        ),
                        Program::Workspace { path } => {
                            ensure!(api::relative_path(path), "invalid_profile_output")
                        }
                    }
                }
                ensure!(
                    matches!(a.steps[0].program, Program::Installed { .. }),
                    "profile_must_start_with_installed_program"
                );
            }
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: String,
    base_revision: Option<String>,
    files: Vec<ManifestFile>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    sha256: String,
    size: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: String,
    sha256: String,
    size: u64,
    media_type: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    binding: Binding,
    execution_id: String,
    authorization_digest: String,
    request: Run,
    state: String,
    updated_at: i64,
    steps: Vec<Value>,
    stdout: Option<Content>,
    stderr: Option<Content>,
    logs_truncated: bool,
    artifacts: Vec<Artifact>,
    diagnostic: Option<String>,
    #[serde(default)]
    created_at: i64,
    /// Machine-readable cause for `cancelled` and `interrupted` records.
    #[serde(default)]
    reason: Option<String>,
}
#[derive(Clone)]
struct Resolved {
    steps: Vec<Step>,
    environment: Vec<EnvPair>,
    // Pin the prepared snapshot against concurrent revalidation while running.
    snapshot_gate: Option<Arc<tokio::sync::Mutex<()>>>,
    runtime_language: Option<String>,
    run_parent: Option<PathBuf>,
}
fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn profile_id(profile: &Profile, binding: &Binding, workspace: &str) -> String {
    digest(&("workspace-profile-v1", profile, binding, workspace))
}
pub(super) const CONSENT_MISSING: &str = "workspace_execution_approval_required";
pub(super) const CONSENT_EXPIRED: &str = "workspace_execution_consent_expired";
pub(super) const CONSENT_BINDING_MISMATCH: &str = "workspace_execution_consent_binding_mismatch";
pub(super) const CONSENT_ENVIRONMENT: &str = "workspace_execution_environment_not_consented";
pub(super) const CONSENT_TIMEOUT: &str = "workspace_execution_timeout_exceeds_consent";
/// The only task-consent matcher. Run admission and inspection both use it, so
/// the displayed consent state is the state that admission enforces. Entries
/// for other owners or devices are never reported.
fn task_consent<'a>(
    p: &'a Policy,
    binding: &Binding,
    workspace: &str,
    run: Option<(&str, u64)>,
    now: i64,
) -> std::result::Result<&'a Authorization, &'static str> {
    let entries: Vec<&Authorization> = p
        .workspace_execution
        .iter()
        .flat_map(|e| &e.authorizations)
        .filter(|a| a.workspace_id == workspace)
        .collect();
    let own: Vec<_> = entries.iter().filter(|a| a.binding == *binding).collect();
    if own.is_empty() {
        let same_owner_device = entries
            .iter()
            .any(|a| a.binding.owner == binding.owner && a.binding.device_id == binding.device_id);
        return Err(if same_owner_device {
            CONSENT_BINDING_MISMATCH
        } else {
            CONSENT_MISSING
        });
    }
    let live: Vec<_> = own.into_iter().filter(|a| a.expires_at > now).collect();
    if live.is_empty() {
        return Err(CONSENT_EXPIRED);
    }
    let Some((environment, timeout)) = run else {
        return Ok(live[0]);
    };
    let listed: Vec<_> = live
        .into_iter()
        .filter(|a| a.environment_ids.iter().any(|e| e == environment))
        .collect();
    if listed.is_empty() {
        return Err(CONSENT_ENVIRONMENT);
    }
    listed
        .into_iter()
        .find(|a| timeout <= a.max_timeout_seconds)
        .copied()
        .ok_or(CONSENT_TIMEOUT)
}
/// Caller-own effective access at this instant. Read from the policy that the
/// next admission will also read; it grants nothing by being displayed.
fn effective_access(
    p: &Policy,
    binding: &Binding,
    workspace: &str,
    now: i64,
    protection: &str,
    execution_backend: &str,
    os_boundary: bool,
) -> Value {
    let consent = match task_consent(p, binding, workspace, None, now) {
        Ok(_) => json!({"state":"active","denial_code":null}),
        Err(code) => json!({"state":match code {
            CONSENT_EXPIRED => "expired",
            CONSENT_BINDING_MISMATCH => "binding_mismatch",
            _ => "missing",
        },"denial_code":code}),
    };
    let expires_at = p
        .workspace_execution
        .iter()
        .flat_map(|e| &e.authorizations)
        .filter(|a| a.binding == *binding && a.workspace_id == workspace)
        .map(|a| a.expires_at)
        .max();
    json!({
        "checked_at": now,
        "binding": {"device_id": binding.device_id, "client_id": binding.client_id, "grant_id": binding.grant_id},
        "device_policy": {"state": "loaded", "allowed_recipes": p.allowed_recipes, "allow_account_permissions": p.allow_account_permissions},
        "task_consent": {"state": consent["state"], "denial_code": consent["denial_code"], "latest_expires_at": expires_at},
        "execution_backend": execution_backend,
        "protection": protection,
        "directory_limits": {
            "applies_to": "file_interface",
            "os_execution_boundary": os_boundary,
            "paths": "workspace-relative manifest, content and artifact paths; traversal, aliases and links refused",
            "programs": if os_boundary {
                "preparation and workspace task subprocesses run via FinShield when isolation_mode is finsafe"
            } else {
                "run with the daemon OS account; they can reach any file, credential or network that account can"
            }
        },
        "enforcement": {"device_policy_read": "every_call", "running_work_check_ms": 1000, "gateway_lease_ms": wire::LEASE_MS}
    })
}
impl Service {
    fn workspace_root(&self, binding: &Binding, id: &str) -> Result<PathBuf> {
        self.workspace(binding, id)?;
        let root = self.0.root.join("workspaces").join(id);
        for name in ["blobs", "uploads", "revisions"] {
            private_subdir(&root.join(name))?;
        }
        Ok(root)
    }
    pub(super) fn recover_executions(&self) -> Result<()> {
        for path in record_paths(&self.0.root.join("executions"))? {
            let mut record: Execution = read_json(&path)?;
            if record.state == "running" {
                record.state = "interrupted".into();
                record.reason = Some("daemon_restarted".into());
                record.diagnostic=Some("Daemon restarted; external side effects may have occurred. This request will not be executed again.".into());
                self.save_execution(&record)?;
            }
        }
        Ok(())
    }
    fn save_execution(&self, record: &Execution) -> Result<()> {
        self.0.audit.append("workspace_execution",json!({"binding_digest":digest(&record.binding),"workspace_id":record.request.workspace_id,"revision":record.request.revision,"execution_id":record.execution_id,"authorization_digest":record.authorization_digest,"environment_id":record.request.environment_id,"action":record.request.action,"state":record.state}))?;
        write_json(
            &self.0.root.join("tmp"),
            &self.0.root.join("executions").join(&record.execution_id),
            record,
        )
    }
    fn execution(&self, binding: &Binding, workspace: &str, id: &str) -> Result<Execution> {
        let j: Execution = read_json(&self.0.root.join("executions").join(id))
            .map_err(|_| anyhow::anyhow!("execution_denied"))?;
        ensure!(
            j.binding == *binding && j.request.workspace_id == workspace && j.execution_id == id,
            "execution_denied"
        );
        Ok(j)
    }
    fn public_execution(&self, j: &Execution) -> Value {
        // A running record is only progress while this daemon holds its live
        // authority lease; otherwise report the gap instead of implying work.
        let (liveness, lease_expires_at) = if j.state == "running" {
            match self.0.active.lock().get(&j.execution_id) {
                Some(a) => ("leased", Some(a.lease.min(a.hard_expiry))),
                None => ("unknown", None),
            }
        } else {
            ("terminal", None)
        };
        let external_effects = match j.state.as_str() {
            "running" => "in_progress",
            "succeeded" | "program_failed" | "artifact_failed" => "completed",
            _ => "uncertain",
        };
        json!({"execution_id":j.execution_id,"device_id":j.binding.device_id,"workspace_id":j.request.workspace_id,"revision":j.request.revision,"environment_id":j.request.environment_id,"action":j.request.action,"authorization_digest":j.authorization_digest,"state":j.state,"reason":j.reason,"liveness":liveness,"lease_expires_at":lease_expires_at,"created_at":(j.created_at>0).then_some(j.created_at),"updated_at":j.updated_at,"observed_at":now_ms(),"observed_by":"device","external_effects":external_effects,"automatic_retry":false,"retry_requires":"new_idempotency_key","steps":j.steps,"stdout":j.stdout,"stderr":j.stderr,"logs_truncated":j.logs_truncated,"artifact_count":j.artifacts.len(),"diagnostic":j.diagnostic,"protection":self.protection_label()})
    }
    pub(super) fn workspace_operation(
        &self,
        call: &Call,
        op: &Op,
        p: &Policy,
        policy_digest: &str,
    ) -> Result<Value> {
        let root = self.workspace_root(&call.binding, op.workspace_id())?;
        match op {
            Op::Inspect { workspace_id } => {
                let head = load_head(&root)?;
                let profiles:Vec<Value>=p.workspace_execution.as_ref().map(|p|p.profiles.iter().map(|pr|json!({"profile_id":pr.profile_id,"environment_id":profile_id(pr,&call.binding,workspace_id),"description":pr.description,"actions":pr.actions.iter().map(|a|a.name.as_str()).collect::<Vec<_>>() })).collect()).unwrap_or_default();
                let now = now_ms();
                let authorized:Vec<Value>=p.workspace_execution.as_ref().map(|p|p.authorizations.iter().filter(|a|a.binding==call.binding&&a.workspace_id==*workspace_id&&a.expires_at>now).map(|a|json!({"environment_ids":a.environment_ids,"expires_at":a.expires_at,"max_timeout_seconds":a.max_timeout_seconds})).collect()).unwrap_or_default();
                Ok(
                    json!({"workspace_id":workspace_id,"head":head.as_ref().map(public_revision),"profiles":profiles,"execution_authorizations":authorized,"effective_access":effective_access(p,&call.binding,workspace_id,now,self.protection_label(),self.workspace_task_execution_backend(),self.guarded_workspace_runs()),"capability":api::CAPABILITY,"protection":self.protection_label(),"isolation":self.isolation_report(),"limits":{"chunk_bytes":api::CHUNK_BYTES,"content_bytes":api::MAX_CONTENT_BYTES,"workspace_blob_bytes":MAX_STORAGE,"revisions":MAX_REVISIONS,"log_bytes_per_stream":LOG_LIMIT}}),
                )
            }
            Op::PutContent {
                sha256,
                size,
                offset,
                data_base64,
                ..
            } => {
                let _records = self.0.records.lock();
                let bytes = BASE64
                    .decode(data_base64)
                    .context("invalid_content_encoding")?;
                ensure!(
                    bytes.len() <= api::CHUNK_BYTES && offset + bytes.len() as u64 <= *size,
                    "invalid_content_chunk"
                );
                let destination = root.join("blobs").join(sha256);
                if destination.exists() {
                    let saved = checked_read(&destination, api::MAX_CONTENT_BYTES)?;
                    ensure!(
                        saved.len() as u64 == *size && sha(&saved) == *sha256,
                        "content_conflict"
                    );
                    ensure!(
                        saved.get(*offset as usize..*offset as usize + bytes.len())
                            == Some(bytes.as_slice()),
                        "content_conflict"
                    );
                    return Ok(json!({"sha256":sha256,"next_offset":size,"complete":true}));
                }
                let path = root.join("uploads").join(sha256);
                if !path.exists() {
                    ensure!(
                        fs::read_dir(root.join("blobs"))?.count()
                            + fs::read_dir(root.join("uploads"))?.count()
                            < MAX_CONTENTS,
                        "workspace_content_limit"
                    );
                    ensure!(*offset == 0, "content_offset_conflict");
                    ensure!(
                        directory_bytes(&root.join("blobs"))?
                            + directory_bytes(&root.join("uploads"))?
                            + *size
                            <= MAX_STORAGE,
                        "workspace_storage_limit"
                    );
                    ensure!(
                        fs::read_dir(root.join("uploads"))?.count() < 64,
                        "upload_limit"
                    );
                    let f = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)?;
                    #[cfg(windows)]
                    fintether_runtime::apply_private_dacl(&path)?;
                    drop(f);
                }
                let mut f = open_regular(&path, true)?;
                let length = f.metadata()?.len();
                if *offset < length {
                    let mut old = vec![0; bytes.len()];
                    f.seek(SeekFrom::Start(*offset))?;
                    f.read_exact(&mut old).context("content_offset_conflict")?;
                    ensure!(old == bytes, "content_offset_conflict");
                } else {
                    ensure!(*offset == length, "content_offset_conflict");
                    // Recheck actual use each time: unfinished uploads never reserve unbounded disk.
                    ensure!(
                        directory_bytes(&root.join("blobs"))?
                            + directory_bytes(&root.join("uploads"))?
                            + bytes.len() as u64
                            <= MAX_STORAGE,
                        "workspace_storage_limit"
                    );
                    f.seek(SeekFrom::End(0))?;
                    f.write_all(&bytes)?;
                    f.sync_all()?;
                }
                let next = f.metadata()?.len();
                drop(f);
                if next == *size {
                    let content = checked_read(&path, api::MAX_CONTENT_BYTES)?;
                    if sha(&content) != *sha256 {
                        fs::remove_file(path)?;
                        anyhow::bail!("content_digest_mismatch");
                    }
                    fs::rename(path, destination)?;
                }
                Ok(json!({"sha256":sha256,"next_offset":next,"complete":next==*size}))
            }
            Op::Publish {
                workspace_id,
                base_revision,
                files,
            } => {
                let _records = self.0.records.lock();
                let mut files = files.clone();
                files.sort_by(|a, b| a.path.cmp(&b.path));
                let mut names = HashSet::new();
                for f in &files {
                    ensure!(
                        names.insert(f.path.to_lowercase()),
                        "workspace_path_collision"
                    );
                    ensure!(
                        !files.iter().any(|other| other
                            .path
                            .to_lowercase()
                            .starts_with(&(f.path.to_lowercase() + "/"))),
                        "workspace_path_collision"
                    );
                    let data =
                        checked_read(&root.join("blobs").join(&f.sha256), api::MAX_CONTENT_BYTES)
                            .context("content_missing")?;
                    ensure!(
                        data.len() as u64 == f.size && sha(&data) == f.sha256,
                        "content_integrity_mismatch"
                    );
                }
                let revision = digest(&(
                    "workspace-revision-v1",
                    &call.binding,
                    workspace_id,
                    base_revision,
                    &files,
                ));
                let head = load_head(&root)?;
                if head.as_ref().is_some_and(|h| h.revision == revision) {
                    return Ok(public_revision(&head.unwrap()));
                }
                ensure!(
                    head.as_ref().map(|h| &h.revision) == base_revision.as_ref(),
                    "workspace_revision_conflict"
                );
                ensure!(
                    record_paths(&root.join("revisions"))?.len() < MAX_REVISIONS,
                    "workspace_revision_limit"
                );
                let manifest = Revision {
                    revision: revision.clone(),
                    base_revision: base_revision.clone(),
                    files,
                };
                write_json(
                    &self.0.root.join("tmp"),
                    &root.join("revisions").join(&revision),
                    &manifest,
                )?;
                self.0.audit.append("workspace_publish",json!({"binding_digest":digest(&call.binding),"workspace_id":workspace_id,"revision":revision,"files":manifest.files.len()}))?;
                write_json(&self.0.root.join("tmp"), &root.join("head.json"), &manifest)?;
                Ok(public_revision(&manifest))
            }
            Op::ReadContent { sha256, offset, .. } => {
                let mut f = open_regular(&root.join("blobs").join(sha256), false)
                    .context("content_denied")?;
                let size = f.metadata()?.len();
                ensure!(
                    size <= api::MAX_CONTENT_BYTES && *offset <= size,
                    "invalid_content_offset"
                );
                f.seek(SeekFrom::Start(*offset))?;
                let mut data = vec![0; api::CHUNK_BYTES.min((size - *offset) as usize)];
                f.read_exact(&mut data)?;
                Ok(
                    json!({"sha256":sha256,"size":size,"offset":offset,"next_offset":offset+data.len() as u64,"data_base64":BASE64.encode(&data),"complete":offset+data.len() as u64==size}),
                )
            }
            Op::Run { request } => self.start_execution(call, request, p, policy_digest, &root),
            Op::GetExecution {
                workspace_id,
                execution_id,
            } => Ok(self.public_execution(&self.execution(
                &call.binding,
                workspace_id,
                execution_id,
            )?)),
            Op::CancelExecution {
                workspace_id,
                execution_id,
            } => {
                let j = self.execution(&call.binding, workspace_id, execution_id)?;
                if let Some(a) = self.0.active.lock().get(execution_id) {
                    self.0.request_cancel(execution_id, a, "cancel_requested");
                }
                Ok(
                    json!({"execution_id":execution_id,"state":j.state,"cancellation_requested":j.state=="running"}),
                )
            }
            Op::ListArtifacts {
                workspace_id,
                execution_id,
                offset,
            } => {
                let j = self.execution(&call.binding, workspace_id, execution_id)?;
                let offset = usize::try_from(*offset)?;
                ensure!(offset <= j.artifacts.len(), "invalid_artifact_offset");
                let page: Vec<_> = j.artifacts.iter().skip(offset).take(8).collect();
                let next = offset + page.len();
                Ok(
                    json!({"execution_id":execution_id,"artifacts":page,"next_offset":next,"complete":next==j.artifacts.len()}),
                )
            }
        }
    }
    fn start_execution(
        &self,
        call: &Call,
        request: &Run,
        p: &Policy,
        policy_digest: &str,
        root: &Path,
    ) -> Result<Value> {
        let _records = self.0.records.lock();
        let id = digest(&(
            "workspace-execution-v1",
            &call.binding,
            &request.workspace_id,
            &request.idempotency_key,
        ));
        let authorization_digest = digest(&("workspace-run-v1", &call.binding, request));
        if self.0.root.join("executions").join(&id).exists() {
            let old = self.execution(&call.binding, &request.workspace_id, &id)?;
            ensure!(
                old.authorization_digest == authorization_digest,
                "execution_identity_conflict"
            );
            let mut existing = self.public_execution(&old);
            existing["idempotent_replay"] = json!(true);
            return Ok(existing);
        }
        let consent = task_consent(
            p,
            &call.binding,
            &request.workspace_id,
            Some((&request.environment_id, request.timeout_seconds)),
            now_ms(),
        )
        .map_err(|code| anyhow::anyhow!(code))?;
        let revision: Revision = read_json(&root.join("revisions").join(&request.revision))
            .context("revision_denied")?;
        ensure!(
            revision.revision == request.revision
                && revision.files.iter().any(|f| f.path == request.entrypoint),
            "entrypoint_missing"
        );
        let frozen_policy = p.clone();
        let jobs = record_paths(&self.0.root.join("executions"))?
            .iter()
            .map(|p| read_json::<Execution>(p))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            jobs.iter().filter(|j| j.binding == call.binding).count() < MAX_EXECUTIONS,
            "execution_storage_limit"
        );
        let permit = self
            .0
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("device_execution_busy"))?;
        let (cancel, rx) = watch::channel(false);
        let record = Execution {
            binding: call.binding.clone(),
            execution_id: id.clone(),
            authorization_digest: authorization_digest.clone(),
            request: request.clone(),
            state: "running".into(),
            updated_at: now_ms(),
            created_at: now_ms(),
            reason: None,
            steps: vec![],
            stdout: None,
            stderr: None,
            logs_truncated: false,
            artifacts: vec![],
            diagnostic: None,
        };
        self.save_execution(&record)?;
        self.0.active.lock().insert(
            id,
            Active {
                cancel,
                binding: call.binding.clone(),
                plan_digest: authorization_digest,
                lease: now_ms() + wire::LEASE_MS,
                hard_expiry: consent.expires_at,
                policy_digest: policy_digest.into(),
            },
        );
        let service = self.clone();
        let started = record.clone();
        let source = root.to_owned();
        tokio::spawn(async move {
            let _permit = permit;
            // Reading/hashing a native toolchain can take seconds on slower
            // disks. It belongs to the job, never the short signed RPC reader.
            let resolver = service.clone();
            let binding = started.binding.clone();
            let request = started.request.clone();
            let result = async {
                let resolved = tokio::task::spawn_blocking(move || {
                    resolver.resolve_profile(&binding, &request, &frozen_policy)
                })
                .await??;
                service
                    .execute_workspace(&started, &source, &revision, resolved, rx.clone())
                    .await
            }
            .await;
            let mut done = started;
            match result {
                Ok(result) => done = result,
                Err(e) => {
                    done.state = if *rx.borrow() {
                        "cancelled"
                    } else {
                        "launch_failed"
                    }
                    .into();
                    done.diagnostic = Some(format!("{e:#}").chars().take(1000).collect());
                }
            }
            done.updated_at = now_ms();
            if done.state == "cancelled" {
                done.reason = service
                    .0
                    .cancel_reasons
                    .lock()
                    .get(&done.execution_id)
                    .map(|r| (*r).to_owned())
                    .or_else(|| Some("authorization_ended".into()));
            }
            if serde_json::to_vec(&done).is_ok_and(|bytes| bytes.len() > 32768) {
                // Bound metadata as well as file bytes. Keep the original
                // request digest for exact retry fencing even when a very
                // large artifact manifest cannot fit the durable record.
                done.artifacts.clear();
                done.request.args.clear();
                done.state = "artifact_failed".into();
                done.diagnostic=Some("Artifact metadata exceeded the durable result limit; reduce the number or length of output names. Execution is not retried.".into());
            }
            // Fail closed: a terminal state is persisted before relinquishing its lease.
            if service.save_execution(&done).is_ok() {
                service.0.active.lock().remove(&done.execution_id);
                service.0.cancel_reasons.lock().remove(&done.execution_id);
            }
        });
        let mut started = self.public_execution(&record);
        started["idempotent_replay"] = json!(false);
        Ok(started)
    }
    fn resolve_profile(&self, binding: &Binding, request: &Run, p: &Policy) -> Result<Resolved> {
        if let Some(profile) = p.workspace_execution.as_ref().and_then(|p| {
            p.profiles
                .iter()
                .find(|pr| profile_id(pr, binding, &request.workspace_id) == request.environment_id)
        }) {
            let action = profile
                .actions
                .iter()
                .find(|a| a.name == request.action)
                .context("unsupported_action")?;
            return Ok(Resolved {
                steps: action.steps.clone(),
                environment: profile
                    .environment
                    .iter()
                    .map(|(key, value)| EnvPair {
                        key: key.clone(),
                        value: value.clone(),
                    })
                    .collect(),
                snapshot_gate: None,
                runtime_language: None,
                run_parent: None,
            });
        }
        ensure!(request.action == "run", "unsupported_action");
        let job = self
            .stored_jobs()?
            .into_iter()
            .find(|j| {
                j.binding == *binding
                    && j.state == "ready"
                    && j.environment_id.as_ref() == Some(&request.environment_id)
            })
            .context("environment_not_ready")?;
        let saved: SavedPlan = read_json(&self.0.root.join("plans").join(&job.plan_id))?;
        ensure!(
            saved.plan.workspace_id == request.workspace_id
                && saved.plan.binding == *binding
                && p.allowed_recipes.contains(&saved.plan.recipe_id),
            "environment_denied"
        );
        let snapshot = self.0.root.join("snapshots").join(&request.environment_id);
        let receipt: Value = read_json(&snapshot.join("verified.json"))?;
        ensure!(
            receipt["environment_id"] == request.environment_id
                && receipt["binding"] == serde_json::to_value(binding)?,
            "environment_integrity_mismatch"
        );
        let package =
            fintether_runtime::catalog::host_package(recipes::language(&saved.plan.recipe_id)?)?;
        let executable = self
            .0
            .root
            .join("runtimes/v1")
            .join(package.id())
            .join(&package.root)
            .join(&package.executable);
        let mut environment = vec![];
        let (exe, args) = match saved.plan.recipe_id.as_str() {
            "python-pptx" => (
                super::project::venv_python(&snapshot),
                vec![
                    "-E".into(),
                    "-s".into(),
                    "-B".into(),
                    "{entrypoint}".into(),
                    "{args}".into(),
                ],
            ),
            "python" => (
                executable,
                vec![
                    "-E".into(),
                    "-s".into(),
                    "-B".into(),
                    "{entrypoint}".into(),
                    "{args}".into(),
                ],
            ),
            "node" | "node-pptx" => {
                // CJS projects resolve their frozen dependencies without copying node_modules into mutable task source.
                environment.push(EnvPair {
                    key: "NODE_PATH".into(),
                    value: snapshot.join("node_modules").to_string_lossy().into_owned(),
                });
                (executable, vec!["{entrypoint}".into(), "{args}".into()])
            }
            _ => anyhow::bail!("unsupported_execution_provider"),
        };
        let gate = self
            .0
            .snapshot_jobs
            .lock()
            .entry(request.environment_id.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let executable_digest = sha(&checked_executable(&exe, 200_000_000)?);
        Ok(Resolved {
            steps: vec![Step {
                program: Program::Installed {
                    path: exe,
                    sha256: executable_digest,
                },
                args,
            }],
            environment,
            snapshot_gate: Some(gate),
            runtime_language: Some(recipes::language(&saved.plan.recipe_id)?.into()),
            run_parent: Some(snapshot),
        })
    }
    async fn execute_workspace(
        &self,
        record: &Execution,
        source: &Path,
        revision: &Revision,
        resolved: Resolved,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Execution> {
        let _snapshot_guard = match &resolved.snapshot_gate {
            Some(gate) => Some(
                tokio::select! {g=gate.lock()=>g,_=super::project::cancelled(&mut cancel)=>anyhow::bail!("cancelled")},
            ),
            None => None,
        };
        if let Some(language) = &resolved.runtime_language {
            let manager = fintether_runtime::Manager::new(&self.0.root)?;
            let isolation = self.admitted_isolation(&record.execution_id)?;
            let runtime = if isolation.guarded {
                // No direct interpreter probe when the FinShield invoker is absent.
                if self.0.finsafe.is_none() {
                    anyhow::bail!("managed_runtime_integrity_failed");
                }
                let hooks = runtime_guarded::inspection_hooks(
                    self,
                    &record.execution_id,
                    cancel.clone(),
                    execution_trace::shared_subprocess_trace(),
                );
                manager.inspect_with(language, Some(&hooks)).await?
            } else {
                manager.inspect(language).await?
            };
            ensure!(
                matches!(runtime.status, fintether_runtime::Status::Ready),
                "managed_runtime_integrity_failed"
            );
        }
        ensure!(!*cancel.borrow(), "cancelled");
        let run = tempfile::Builder::new().prefix(".execute-").tempdir_in(
            resolved
                .run_parent
                .as_ref()
                .unwrap_or(&self.0.root.join("tmp")),
        )?;
        let root = run.path().to_owned();
        let source = source.to_owned();
        let materialized = revision.clone();
        let destination = root.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            for f in &materialized.files {
                let bytes = checked_read(
                    &source.join("blobs").join(&f.sha256),
                    api::MAX_CONTENT_BYTES,
                )?;
                ensure!(
                    sha(&bytes) == f.sha256 && bytes.len() as u64 == f.size,
                    "revision_integrity_mismatch"
                );
                let path = destination.join(&f.path);
                create_parents(&destination, &path)?;
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)?;
                file.write_all(&bytes)?;
            }
            private_subdir(&destination.join("artifacts"))?;
            private_subdir(&destination.join(".tmp"))?;
            Ok(())
        })
        .await??;
        let mut done = record.clone();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let started = tokio::time::Instant::now();
        // A later step can fail before launch. Keep the completed steps and
        // still collect their output instead of returning the initial record.
        let outcome: Result<()> = async {
            for (index, step) in resolved.steps.iter().enumerate() {
                ensure!(!*cancel.borrow(), "cancelled");
                let (current, current_digest) = policy(&self.0.policy)?;
                let active = self
                    .0
                    .active
                    .lock()
                    .get(&record.execution_id)
                    .map(|a| (a.policy_digest.clone(), a.hard_expiry));
                let ended = match active {
                    None => Some("authorization_ended"),
                    Some((expected, _))
                        if current_digest != expected || current.workspace_execution.is_none() =>
                    {
                        Some("policy_changed")
                    }
                    Some((_, expiry)) if now_ms() >= expiry => Some("consent_expired"),
                    Some(_) => None,
                };
                if let Some(reason) = ended {
                    self.0
                        .cancel_reasons
                        .lock()
                        .entry(record.execution_id.clone())
                        .or_insert(reason);
                    anyhow::bail!("execution_authorization_ended");
                }
                let remaining = record
                    .request
                    .timeout_seconds
                    .saturating_sub(started.elapsed().as_secs());
                if remaining == 0 {
                    done.state = "timed_out".into();
                    break;
                }
                let (exe, expected_hash) = match &step.program {
                    Program::Installed { path, sha256 } => (path.clone(), Some(sha256)),
                    Program::Workspace { path } => {
                        ensure!(index > 0, "unbuilt_program");
                        ensure!(
                            !revision.files.iter().any(|f| f.path == *path),
                            "compiled_program_overlaps_source"
                        );
                        (safe_path(&root, path)?, None)
                    }
                };
                if let Some(expected_hash) = expected_hash {
                    let path = exe.clone();
                    let expected = expected_hash.clone();
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        ensure!(
                            sha(&checked_executable(&path, 200_000_000)?) == expected,
                            "profile_executable_changed"
                        );
                        Ok(())
                    })
                    .await??;
                }
                let mut args = Vec::new();
                for arg in &step.args {
                    match arg.as_str() {
                        "{entrypoint}" => args.push(
                            root.join(&record.request.entrypoint)
                                .to_string_lossy()
                                .into_owned(),
                        ),
                        "{args}" => args.extend(record.request.args.clone()),
                        "{workspace}" => args.push(root.to_string_lossy().into_owned()),
                        _ => args.push(arg.replace("{workspace}", &root.to_string_lossy())),
                    }
                }
                let mut environment = resolved.environment.clone();
                for pair in &mut environment {
                    pair.value = pair.value.replace("{workspace}", &root.to_string_lossy());
                }
                for (key, value) in [
                    (
                        "PATH",
                        exe.parent().unwrap_or(&root).to_string_lossy().into_owned(),
                    ),
                    ("TMPDIR", root.join(".tmp").to_string_lossy().into_owned()),
                    ("TEMP", root.join(".tmp").to_string_lossy().into_owned()),
                    ("TMP", root.join(".tmp").to_string_lossy().into_owned()),
                    ("PYTHONDONTWRITEBYTECODE", "1".into()),
                ] {
                    if !environment
                        .iter()
                        .any(|pair| pair.key.eq_ignore_ascii_case(key))
                    {
                        environment.push(EnvPair {
                            key: key.into(),
                            value,
                        });
                    }
                }
                #[cfg(windows)]
                if let Some(value) = std::env::var_os("SystemRoot") {
                    environment.push(EnvPair {
                        key: "SystemRoot".into(),
                        value: value.to_string_lossy().into_owned(),
                    });
                }
                let decl = ToolDecl {
                    name: "workspace_action".into(),
                    description: "Owner-authorized dynamic task".into(),
                    kind: ToolKind::Command,
                    intent: fintether_protocol::tool::ToolIntent::Write,
                    long_running: false,
                    command: exe.to_string_lossy().into_owned(),
                    args_template: vec![],
                    input_schema: json!({}),
                    cwd: Some(root.to_string_lossy().into_owned()),
                    env: environment,
                    timeout_secs: remaining,
                    max_output_bytes: LOG_LIMIT,
                    max_concurrency: 1,
                    include_tools: vec![],
                    exclude_tools: vec![],
                };
                let isolation = self.admitted_isolation(&record.execution_id)?;
                let ctx = self.run_command_context_for_snapshot(&root, true, isolation);
                let result = run_command_tool(&decl, args, cancel.clone(), &ctx).await;
                match result {
                    Ok(r) => {
                        append_log(
                            &mut stdout,
                            r.value["stdout"].as_str().unwrap_or("").as_bytes(),
                            &mut done.logs_truncated,
                        );
                        append_log(
                            &mut stderr,
                            r.value["stderr"].as_str().unwrap_or("").as_bytes(),
                            &mut done.logs_truncated,
                        );
                        done.logs_truncated |= r.value["truncated"].as_bool().unwrap_or(false);
                        let cancelled = r.value["cancelled"].as_bool().unwrap_or(false);
                        done.steps.push(execution_trace::workspace_step_record(
                            self, index, &r, cancelled,
                        ));
                        done.state = if cancelled {
                            "cancelled"
                        } else if r.timed_out {
                            "timed_out"
                        } else if r.exit_code != 0 {
                            "program_failed"
                        } else {
                            "succeeded"
                        }
                        .into();
                        if done.state != "succeeded" {
                            break;
                        }
                    }
                    Err(e) => {
                        return Err(e);
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = outcome {
            let msg = format!("{e:#}");
            let authorization_revoked = msg.contains("execution_authorization_ended");
            done.state = if *cancel.borrow() || authorization_revoked {
                "cancelled"
            } else {
                "launch_failed"
            }
            .into();
            done.diagnostic = Some(msg.chars().take(1000).collect());
        }
        let service = self.clone();
        let workspace = record.request.workspace_id.clone();
        let binding = record.binding.clone();
        tokio::task::spawn_blocking(move || {
            let content_root = match service.workspace_root(&binding, &workspace) {
                Ok(root) => root,
                Err(e) => {
                    done.logs_truncated |= !stdout.is_empty() || !stderr.is_empty();
                    collection_failure(&mut done, "Result collection failed", &e);
                    return done;
                }
            };
            let _records = service.0.records.lock();
            // A full quota or an I/O failure in one stream must not discard
            // the process result or prevent collecting the other outputs.
            match store_blob(&content_root, &stdout) {
                Ok(content) => done.stdout = Some(content),
                Err(e) => {
                    done.logs_truncated |= !stdout.is_empty();
                    collection_failure(&mut done, "Stdout collection failed", &e);
                }
            }
            match store_blob(&content_root, &stderr) {
                Ok(content) => done.stderr = Some(content),
                Err(e) => {
                    done.logs_truncated |= !stderr.is_empty();
                    collection_failure(&mut done, "Stderr collection failed", &e);
                }
            }
            match collect_artifacts(
                &root.join("artifacts"),
                &root.join("artifacts"),
                &content_root,
                &mut done.artifacts,
                &mut 0u64,
                &mut 0usize,
            ) {
                Ok(()) => {}
                Err(e) => {
                    collection_failure(&mut done, "Artifact collection failed", &e);
                }
            }
            // The run directory is private mutable scratch, never a published revision.
            drop(run);
            done
        })
        .await
        .context("workspace_result_collection_task_failed")
    }
}
fn collection_failure(record: &mut Execution, context: &str, error: &anyhow::Error) {
    let message = format!("{context}: {error:#}");
    let diagnostic = match &record.diagnostic {
        Some(previous) => format!("{previous}; {message}"),
        None => message,
    };
    record.diagnostic = Some(diagnostic.chars().take(1000).collect());
    if record.state == "succeeded" {
        record.state = "artifact_failed".into();
    }
}
fn public_revision(revision: &Revision) -> Value {
    json!({"revision":revision.revision,"base_revision":revision.base_revision,"file_count":revision.files.len(),"manifest_digest":digest(&revision.files)})
}
fn append_log(target: &mut Vec<u8>, bytes: &[u8], truncated: &mut bool) {
    let n = (LOG_LIMIT - target.len()).min(bytes.len());
    target.extend_from_slice(&bytes[..n]);
    *truncated |= n < bytes.len();
}
fn load_head(root: &Path) -> Result<Option<Revision>> {
    if root.join("head.json").exists() {
        Ok(Some(read_json(&root.join("head.json"))?))
    } else {
        Ok(None)
    }
}
fn record_paths(root: &Path) -> Result<Vec<PathBuf>> {
    Ok(fs::read_dir(root)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(wire::identifier))
        .map(|e| e.path())
        .collect())
}
fn directory_bytes(root: &Path) -> Result<u64> {
    let mut total = 0u64;
    for e in fs::read_dir(root)? {
        let e = e?;
        let m = fs::symlink_metadata(e.path())?;
        ensure!(m.is_file() && !is_link(&m), "unsafe_content_storage");
        total = total
            .checked_add(m.len())
            .context("content_storage_overflow")?;
    }
    Ok(total)
}
fn is_link(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_type().is_symlink() || m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}
fn open_regular(path: &Path, write: bool) -> Result<fs::File> {
    open_native_regular(path, write, false)
}
fn checked_executable(path: &Path, max: u64) -> Result<Vec<u8>> {
    // System toolchains may legitimately share an inode (e.g. Apple's clang).
    // Only owner-pinned executable reads allow this; source and artifact reads
    // still refuse hard links. Resolve the configured native executable first.
    let file = open_native_regular(&path.canonicalize()?, false, true)?;
    ensure!(file.metadata()?.len() <= max, "executable_too_large");
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= max, "executable_too_large");
    Ok(bytes)
}
fn open_native_regular(path: &Path, write: bool, trusted_executable: bool) -> Result<fs::File> {
    #[cfg(not(unix))]
    let _ = trusted_executable;
    let mut options = fs::OpenOptions::new();
    options.read(true).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000);
    }
    let file = options.open(path)?;
    let m = file.metadata()?;
    ensure!(m.is_file() && !is_link(&m), "unsafe_workspace_file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            trusted_executable || m.nlink() == 1,
            "linked_workspace_file"
        );
    }
    Ok(file)
}
fn checked_read(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = open_regular(path, false)?;
    ensure!(f.metadata()?.len() <= max, "content_too_large");
    let mut data = Vec::new();
    f.take(max + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= max, "content_too_large");
    Ok(data)
}
fn create_parents(root: &Path, path: &Path) -> Result<()> {
    let parent = path.parent().context("missing_parent")?;
    let mut at = root.to_owned();
    for part in parent.strip_prefix(root)?.components() {
        at.push(part);
        private_subdir(&at)?;
    }
    Ok(())
}
fn safe_path(root: &Path, relative: &str) -> Result<PathBuf> {
    ensure!(api::relative_path(relative), "invalid_workspace_path");
    let mut at = root.to_owned();
    for part in relative.split('/') {
        at.push(part);
        let m = fs::symlink_metadata(&at)?;
        ensure!(!is_link(&m), "workspace_link_denied");
    }
    Ok(at)
}
fn store_blob(root: &Path, data: &[u8]) -> Result<Content> {
    ensure!(
        data.len() as u64 <= api::MAX_CONTENT_BYTES,
        "content_too_large"
    );
    let hash = sha(data);
    let path = root.join("blobs").join(&hash);
    if !path.exists() {
        ensure!(
            fs::read_dir(root.join("blobs"))?.count() + fs::read_dir(root.join("uploads"))?.count()
                < MAX_CONTENTS,
            "workspace_content_limit"
        );
        ensure!(
            directory_bytes(&root.join("blobs"))?
                + directory_bytes(&root.join("uploads"))?
                + data.len() as u64
                <= MAX_STORAGE,
            "workspace_storage_limit"
        );
        let mut temp = tempfile::NamedTempFile::new_in(root.join("blobs"))?;
        temp.write_all(data)?;
        temp.as_file().sync_all()?;
        temp.persist(&path)?;
        #[cfg(windows)]
        fintether_runtime::apply_private_dacl(&path)?;
    }
    Ok(Content {
        sha256: hash,
        size: data.len() as u64,
    })
}
fn collect_artifacts(
    base: &Path,
    at: &Path,
    root: &Path,
    out: &mut Vec<Artifact>,
    total: &mut u64,
    visited: &mut usize,
) -> Result<()> {
    let m = fs::symlink_metadata(at)?;
    ensure!(m.is_dir() && !is_link(&m), "unsafe_artifact_directory");
    let relative = at.strip_prefix(base)?;
    ensure!(
        relative.components().count() <= 16,
        "artifact_path_too_deep"
    );
    for entry in fs::read_dir(at)? {
        *visited += 1;
        ensure!(*visited <= 512, "artifact_entry_limit");
        let path = entry?.path();
        let m = fs::symlink_metadata(&path)?;
        ensure!(!is_link(&m), "artifact_link_denied");
        if m.is_dir() {
            collect_artifacts(base, &path, root, out, total, visited)?;
        } else {
            ensure!(out.len() < 64, "artifact_count_limit");
            let bytes = checked_read(&path, api::MAX_CONTENT_BYTES)?;
            *total += bytes.len() as u64;
            ensure!(*total <= api::MAX_CONTENT_BYTES, "artifact_bytes_limit");
            let relative = path
                .strip_prefix(base)?
                .to_str()
                .context("artifact_path_encoding")?
                .replace('\\', "/");
            ensure!(api::relative_path(&relative), "invalid_artifact_path");
            let content = store_blob(root, &bytes)?;
            let media_type = match path.extension().and_then(|s| s.to_str()) {
                Some("pptx") => {
                    "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                }
                Some("png") => "image/png",
                Some("svg") => "image/svg+xml",
                Some("pdf") => "application/pdf",
                Some("json") => "application/json",
                _ => "application/octet-stream",
            };
            out.push(Artifact {
                path: relative,
                sha256: content.sha256,
                size: content.size,
                media_type: media_type.into(),
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{binding, call, setup, value};
    use super::*;
    pub(super) fn invoke(s: &Service, op: Op) -> Value {
        value(s, Operation::Workspace { request: op })
    }
    pub(super) fn upload(s: &Service, w: &str, bytes: &[u8]) -> ManifestFile {
        let digest = sha(bytes);
        for (index, data) in bytes.chunks(api::CHUNK_BYTES).enumerate() {
            invoke(
                s,
                Op::PutContent {
                    workspace_id: w.into(),
                    sha256: digest.clone(),
                    size: bytes.len() as u64,
                    offset: (index * api::CHUNK_BYTES) as u64,
                    data_base64: BASE64.encode(data),
                },
            );
        }
        ManifestFile {
            path: "src/task.txt".into(),
            sha256: digest,
            size: bytes.len() as u64,
        }
    }
    pub(super) fn create(s: &Service) -> String {
        value(
            s,
            Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
        )["workspace_id"]
            .as_str()
            .unwrap()
            .into()
    }
    #[tokio::test]
    async fn inspection_reports_the_effective_account_mode() {
        let (_temp, s, _) = setup();
        let w = create(&s);
        let found = invoke(&s, Op::Inspect { workspace_id: w });
        assert_eq!(
            found["protection"],
            json!(super::super::ACCOUNT_PERMISSIONS_MODE)
        );
        assert_eq!(
            found["isolation"],
            super::super::isolation_report_account_default()
        );
        assert_eq!(found["isolation"]["effective_mode"], found["protection"]);
        assert_eq!(found["isolation"]["os_sandbox"], json!(false));
    }
    #[tokio::test]
    async fn chunks_revisions_binary_integrity_and_foreign_binding() {
        let (_temp, s, _) = setup();
        let w = create(&s);
        let bytes: Vec<u8> = (0..7000).map(|i| (i % 256) as u8).collect();
        let file = upload(&s, &w, &bytes);
        let rev = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: None,
                files: vec![file.clone()],
            },
        );
        assert_eq!(
            rev,
            invoke(
                &s,
                Op::Publish {
                    workspace_id: w.clone(),
                    base_revision: None,
                    files: vec![file.clone()]
                }
            )
        );
        let mut actual = Vec::new();
        let mut offset = 0;
        loop {
            let p = invoke(
                &s,
                Op::ReadContent {
                    workspace_id: w.clone(),
                    sha256: file.sha256.clone(),
                    offset,
                },
            );
            actual.extend(BASE64.decode(p["data_base64"].as_str().unwrap()).unwrap());
            offset = p["next_offset"].as_u64().unwrap();
            if p["complete"] == true {
                break;
            }
        }
        assert_eq!(actual, bytes);
        let mut changed = file.clone();
        changed.path = "other.txt".into();
        let conflict = s.handle(&call(
            binding("grant-a"),
            Operation::Workspace {
                request: Op::Publish {
                    workspace_id: w.clone(),
                    base_revision: None,
                    files: vec![changed],
                },
            },
        ));
        assert_eq!(
            conflict.error_code.as_deref(),
            Some("workspace_revision_conflict")
        );
        let foreign = s.handle(&call(
            binding("grant-b"),
            Operation::Workspace {
                request: Op::ReadContent {
                    workspace_id: w,
                    sha256: file.sha256,
                    offset: 0,
                },
            },
        ));
        assert_eq!(foreign.error_code.as_deref(), Some("workspace_denied"));
    }
    #[tokio::test]
    async fn invalid_hash_partial_upload_and_case_aliases_are_refused() {
        let (_temp, s, _) = setup();
        let w = create(&s);
        let data = b"expected content";
        let bad = s.handle(&call(
            binding("grant-a"),
            Operation::Workspace {
                request: Op::PutContent {
                    workspace_id: w.clone(),
                    sha256: "a".repeat(64),
                    size: data.len() as u64,
                    offset: 0,
                    data_base64: BASE64.encode(data),
                },
            },
        ));
        assert_eq!(bad.error_code.as_deref(), Some("content_digest_mismatch"));
        let f = upload(&s, &w, data);
        let mut alias = f.clone();
        alias.path = f.path.to_uppercase();
        let bad = s.handle(&call(
            binding("grant-a"),
            Operation::Workspace {
                request: Op::Publish {
                    workspace_id: w.clone(),
                    base_revision: None,
                    files: vec![f, alias],
                },
            },
        ));
        assert_eq!(bad.error_code.as_deref(), Some("workspace_path_collision"));
    }
    #[cfg(unix)]
    pub(super) fn authorize(path: &Path, s: &Service, w: &str) -> String {
        let program = PathBuf::from("/bin/sh").canonicalize().unwrap();
        let profile = Profile {
            profile_id: "shell-fixture".into(),
            description: "Explicit native test fixture".into(),
            environment: Default::default(),
            actions: vec![Action {
                name: "run".into(),
                steps: vec![Step {
                    program: Program::Installed {
                        sha256: sha(&checked_read(&program, 200_000_000).unwrap()),
                        path: program,
                    },
                    args: vec!["{entrypoint}".into(), "{args}".into()],
                }],
            }],
        };
        let id = profile_id(&profile, &binding("grant-a"), w);
        let mut policy = policy(path).unwrap().0;
        policy.workspace_execution = Some(ExecutionPolicy {
            profiles: vec![profile],
            authorizations: vec![Authorization {
                binding: binding("grant-a"),
                workspace_id: w.into(),
                environment_ids: vec![id.clone()],
                expires_at: now_ms() + 60_000,
                max_timeout_seconds: 30,
            }],
        });
        fs::write(path, serde_json::to_vec(&policy).unwrap()).unwrap();
        let _ = s;
        id
    }
    /// Drop per-observation fields so durable results compare exactly.
    #[cfg(unix)]
    pub(super) fn stable(mut v: Value) -> Value {
        if let Some(o) = v.as_object_mut() {
            o.remove("observed_at");
            o.remove("idempotent_replay");
        }
        v
    }
    #[cfg(unix)]
    pub(super) async fn wait(s: &Service, w: &str, id: &str) -> Value {
        for _ in 0..200 {
            let r = invoke(
                s,
                Op::GetExecution {
                    workspace_id: w.into(),
                    execution_id: id.into(),
                },
            );
            if r["state"] != "running" {
                return r;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("execution did not finish")
    }
    #[cfg(unix)]
    pub(super) fn run(w: &str, r: &str, e: &str) -> Run {
        Run {
            workspace_id: w.into(),
            revision: r.into(),
            environment_id: e.into(),
            action: "run".into(),
            entrypoint: "src/task.txt".into(),
            args: vec![],
            timeout_seconds: 10,
            idempotency_key: uuid::Uuid::new_v4().to_string(),
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_consent_failure_diagnostics_fix_artifacts_and_idempotent_recovery() {
        let (_temp, s, path) = setup();
        let w = create(&s);
        let f = upload(&s, &w, b"printf 'actual traceback\n' >&2; exit 7\n");
        let rev = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: None,
                files: vec![f],
            },
        );
        let denied = s.handle(&call(
            binding("grant-a"),
            Operation::Workspace {
                request: Op::Run {
                    request: run(&w, rev["revision"].as_str().unwrap(), &"a".repeat(64)),
                },
            },
        ));
        assert_eq!(
            denied.error_code.as_deref(),
            Some("workspace_execution_approval_required")
        );
        let environment = authorize(&path, &s, &w);
        let request = run(&w, rev["revision"].as_str().unwrap(), &environment);
        let accepted = invoke(
            &s,
            Op::Run {
                request: request.clone(),
            },
        );
        let id = accepted["execution_id"].as_str().unwrap();
        let done = wait(&s, &w, id).await;
        assert_eq!(done["state"], "program_failed");
        assert_eq!(done["steps"][0]["exit_code"], 7);
        let log = invoke(
            &s,
            Op::ReadContent {
                workspace_id: w.clone(),
                sha256: done["stderr"]["sha256"].as_str().unwrap().into(),
                offset: 0,
            },
        );
        assert_eq!(
            BASE64.decode(log["data_base64"].as_str().unwrap()).unwrap(),
            b"actual traceback\n"
        );
        assert_eq!(
            invoke(
                &s,
                Op::Run {
                    request: request.clone()
                }
            )["execution_id"],
            id
        );
        let mut other = request.clone();
        other.args = vec!["changed".into()];
        assert_eq!(
            s.handle(&call(
                binding("grant-a"),
                Operation::Workspace {
                    request: Op::Run { request: other }
                }
            ))
            .error_code
            .as_deref(),
            Some("execution_identity_conflict")
        );
        let f = upload(
            &s,
            &w,
            b"printf 'finished\n';printf '\\000\\377test' > artifacts/output.bin\n",
        );
        let fixed = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: Some(rev["revision"].as_str().unwrap().into()),
                files: vec![f],
            },
        );
        let fixed = invoke(
            &s,
            Op::Run {
                request: run(&w, fixed["revision"].as_str().unwrap(), &environment),
            },
        );
        let done = wait(&s, &w, fixed["execution_id"].as_str().unwrap()).await;
        assert_eq!(done["state"], "succeeded", "{done}");
        let artifacts = invoke(
            &s,
            Op::ListArtifacts {
                workspace_id: w.clone(),
                execution_id: done["execution_id"].as_str().unwrap().into(),
                offset: 0,
            },
        );
        assert_eq!(artifacts["artifacts"][0]["size"], 6);
        s.recover_executions().unwrap();
        assert_eq!(invoke(&s, Op::Run { request })["state"], "program_failed");
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn log_storage_quota_preserves_exit_status_and_available_logs() {
        for (exit_code, available_stream, bytes, missing_stream) in [
            (0, "stdout", b"retained stdout\n".as_slice(), "stderr"),
            (7, "stderr", b"actual error\n".as_slice(), "stdout"),
        ] {
            let (_temp, s, path) = setup();
            let w = create(&s);
            let environment = authorize(&path, &s, &w);
            let f = upload(
                &s,
                &w,
                format!(
                    "printf 'retained stdout\\n'; printf 'actual error\\n' >&2; printf 'built output' > artifacts/build.txt; exit {exit_code}\n"
                )
                .as_bytes(),
            );
            let rev = invoke(
                &s,
                Op::Publish {
                    workspace_id: w.clone(),
                    base_revision: None,
                    files: vec![f],
                },
            );
            let root = s.workspace_root(&binding("grant-a"), &w).unwrap();
            // Existing blobs remain collectable at the quota. Exercise failure
            // in either stream without losing the other stream or artifacts.
            let available = store_blob(&root, bytes).unwrap();
            store_blob(&root, b"built output").unwrap();
            for index in 0..MAX_CONTENTS - 3 {
                store_blob(&root, format!("prior content {index}").as_bytes()).unwrap();
            }
            let request = run(&w, rev["revision"].as_str().unwrap(), &environment);
            let job = invoke(
                &s,
                Op::Run {
                    request: request.clone(),
                },
            );
            let id = job["execution_id"].as_str().unwrap();
            let done = wait(&s, &w, id).await;
            assert_eq!(
                done["state"],
                if exit_code == 0 {
                    "artifact_failed"
                } else {
                    "program_failed"
                },
                "{done}"
            );
            assert_eq!(done["steps"].as_array().unwrap().len(), 1);
            assert_eq!(done["steps"][0]["exit_code"], exit_code);
            assert_eq!(done[available_stream]["sha256"], available.sha256);
            assert!(done[missing_stream].is_null());
            let log = invoke(
                &s,
                Op::ReadContent {
                    workspace_id: w.clone(),
                    sha256: available.sha256,
                    offset: 0,
                },
            );
            assert_eq!(
                BASE64.decode(log["data_base64"].as_str().unwrap()).unwrap(),
                bytes
            );
            assert_eq!(done["artifact_count"], 1);
            assert_eq!(done["logs_truncated"], true);
            let diagnostic = done["diagnostic"].as_str().unwrap();
            let context = if missing_stream == "stdout" {
                "Stdout"
            } else {
                "Stderr"
            };
            assert!(
                diagnostic.contains(&format!("{context} collection failed")),
                "{done}"
            );
            assert!(diagnostic.contains("workspace_content_limit"), "{done}");
            let saved = s.execution(&binding("grant-a"), &w, id).unwrap();
            assert_eq!(stable(s.public_execution(&saved)), stable(done.clone()));
            s.recover_executions().unwrap();
            assert_eq!(stable(invoke(&s, Op::Run { request })), stable(done));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn later_executable_hash_failure_preserves_completed_step_logs_and_artifacts() {
        let (_temp, s, path) = setup();
        let w = create(&s);
        authorize(&path, &s, &w);
        let mut p = policy(&path).unwrap().0;
        let execution = p.workspace_execution.as_mut().unwrap();
        let profile = &mut execution.profiles[0];
        let mut second = profile.actions[0].steps[0].clone();
        if let Program::Installed { sha256, .. } = &mut second.program {
            *sha256 = "0".repeat(64);
        }
        profile.actions[0].steps.push(second);
        let environment = profile_id(profile, &binding("grant-a"), &w);
        execution.authorizations[0].environment_ids = vec![environment.clone()];
        fs::write(&path, serde_json::to_vec(&p).unwrap()).unwrap();
        let f = upload(
            &s,
            &w,
            b"printf 'build completed\\n'; printf 'build warning\\n' >&2; printf 'built output' > artifacts/build.txt\n",
        );
        let rev = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: None,
                files: vec![f],
            },
        );
        let request = run(&w, rev["revision"].as_str().unwrap(), &environment);
        let job = invoke(
            &s,
            Op::Run {
                request: request.clone(),
            },
        );
        let id = job["execution_id"].as_str().unwrap();
        let done = wait(&s, &w, id).await;
        assert_eq!(done["state"], "launch_failed", "{done}");
        assert_eq!(done["steps"].as_array().unwrap().len(), 1);
        assert_eq!(done["steps"][0]["exit_code"], 0);
        assert_eq!(done["diagnostic"], "profile_executable_changed");
        for (stream, expected) in [
            ("stdout", b"build completed\n".as_slice()),
            ("stderr", b"build warning\n".as_slice()),
        ] {
            let log = invoke(
                &s,
                Op::ReadContent {
                    workspace_id: w.clone(),
                    sha256: done[stream]["sha256"].as_str().unwrap().into(),
                    offset: 0,
                },
            );
            assert_eq!(
                BASE64.decode(log["data_base64"].as_str().unwrap()).unwrap(),
                expected
            );
        }
        let artifacts = invoke(
            &s,
            Op::ListArtifacts {
                workspace_id: w.clone(),
                execution_id: id.into(),
                offset: 0,
            },
        );
        assert_eq!(artifacts["artifacts"][0]["path"], "build.txt");
        assert_eq!(artifacts["artifacts"][0]["sha256"], sha(b"built output"));
        let saved = s.execution(&binding("grant-a"), &w, id).unwrap();
        assert_eq!(stable(s.public_execution(&saved)), stable(done.clone()));
        s.recover_executions().unwrap();
        assert_eq!(stable(invoke(&s, Op::Run { request })), stable(done));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancellation_timeout_large_logs_and_immutable_revisions() {
        let (_temp, s, path) = setup();
        let w = create(&s);
        let environment = authorize(&path, &s, &w);
        let f = upload(&s, &w, b"printf 'before timeout\n';sleep 20\n");
        let rev = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: None,
                files: vec![f],
            },
        );
        let mut request = run(&w, rev["revision"].as_str().unwrap(), &environment);
        request.timeout_seconds = 1;
        let job = invoke(&s, Op::Run { request });
        let done = wait(&s, &w, job["execution_id"].as_str().unwrap()).await;
        assert_eq!(done["state"], "timed_out");
        assert!(done["stdout"]["size"].as_u64().unwrap() > 0);
        let job = invoke(
            &s,
            Op::Run {
                request: run(&w, rev["revision"].as_str().unwrap(), &environment),
            },
        );
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        invoke(
            &s,
            Op::CancelExecution {
                workspace_id: w.clone(),
                execution_id: job["execution_id"].as_str().unwrap().into(),
            },
        );
        assert_eq!(
            wait(&s, &w, job["execution_id"].as_str().unwrap()).await["state"],
            "cancelled"
        );
        let f = upload(
            &s,
            &w,
            b"i=0;while [ $i -lt 10000 ];do printf 'line-%s\\n' $i;i=$((i+1));done\n",
        );
        let newer = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: Some(rev["revision"].as_str().unwrap().into()),
                files: vec![f],
            },
        );
        let job = invoke(
            &s,
            Op::Run {
                request: run(&w, newer["revision"].as_str().unwrap(), &environment),
            },
        );
        let done = wait(&s, &w, job["execution_id"].as_str().unwrap()).await;
        assert_eq!(done["state"], "succeeded");
        assert!(done["stdout"]["size"].as_u64().unwrap() > 4000);
        assert!(read_json::<Revision>(
            &s.0.root
                .join("workspaces")
                .join(&w)
                .join("revisions")
                .join(rev["revision"].as_str().unwrap())
        )
        .is_ok());
    }
}

#[cfg(all(test, unix))]
mod consent_expiry_tests {
    use super::super::tests::setup;
    use super::tests::{authorize, create, invoke, run, upload, wait};
    use super::*;
    #[tokio::test]
    async fn unchanged_policy_still_expires_and_artifact_links_never_export_host_files() {
        let (_temp, s, path) = setup();
        let w = create(&s);
        let environment = authorize(&path, &s, &w);
        let f = upload(&s, &w, b"printf 'started\\n';sleep 30\n");
        let rev = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: None,
                files: vec![f],
            },
        );
        let mut p = policy(&path).unwrap().0;
        p.workspace_execution.as_mut().unwrap().authorizations[0].expires_at = now_ms() + 1000;
        fs::write(&path, serde_json::to_vec(&p).unwrap()).unwrap();
        let job = invoke(
            &s,
            Op::Run {
                request: run(&w, rev["revision"].as_str().unwrap(), &environment),
            },
        );
        assert_eq!(
            wait(&s, &w, job["execution_id"].as_str().unwrap()).await["state"],
            "cancelled"
        );
        authorize(&path, &s, &w);
        let f = upload(&s, &w, b"ln -s /etc/passwd artifacts/leak\n");
        let rev = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: Some(rev["revision"].as_str().unwrap().into()),
                files: vec![f],
            },
        );
        let job = invoke(
            &s,
            Op::Run {
                request: run(&w, rev["revision"].as_str().unwrap(), &environment),
            },
        );
        let done = wait(&s, &w, job["execution_id"].as_str().unwrap()).await;
        assert_eq!(done["state"], "artifact_failed");
        assert_eq!(done["artifact_count"], 0);
    }

    #[tokio::test]
    async fn effective_access_agrees_with_enforced_run_admission() {
        use super::super::tests::{binding, call};
        let (_temp, s, path) = setup();
        let w = create(&s);
        let environment = authorize(&path, &s, &w);
        let f = upload(&s, &w, b"exit 0\n");
        let rev = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: None,
                files: vec![f],
            },
        );
        let rev = rev["revision"].as_str().unwrap().to_owned();
        let inspect = |s: &Service| {
            invoke(
                s,
                Op::Inspect {
                    workspace_id: w.clone(),
                },
            )["effective_access"]
                .clone()
        };
        let attempt = |s: &Service, environment: &str, timeout: u64| {
            let mut request = run(&w, &rev, environment);
            request.timeout_seconds = timeout;
            s.handle(&call(
                binding("grant-a"),
                Operation::Workspace {
                    request: Op::Run { request },
                },
            ))
            .error_code
        };
        let edit = |change: &dyn Fn(&mut Authorization)| {
            let mut p = policy(&path).unwrap().0;
            change(&mut p.workspace_execution.as_mut().unwrap().authorizations[0]);
            fs::write(&path, serde_json::to_vec(&p).unwrap()).unwrap();
        };

        let view = inspect(&s);
        assert_eq!(view["task_consent"]["state"], "active");
        assert_eq!(view["binding"]["grant_id"], "grant-a");
        assert_eq!(view["execution_backend"], "builtin");
        assert_eq!(view["protection"], "os_account_permissions");
        assert_eq!(view["directory_limits"]["applies_to"], "file_interface");
        assert_eq!(view["directory_limits"]["os_execution_boundary"], false);
        assert_eq!(
            attempt(&s, &"b".repeat(64), 10).as_deref(),
            Some(CONSENT_ENVIRONMENT)
        );
        assert_eq!(
            attempt(&s, &environment, 31).as_deref(),
            Some(CONSENT_TIMEOUT)
        );
        let allowed = invoke(
            &s,
            Op::Run {
                request: run(&w, &rev, &environment),
            },
        );
        assert_eq!(
            wait(&s, &w, allowed["execution_id"].as_str().unwrap()).await["state"],
            "succeeded"
        );

        edit(&|a| a.expires_at = now_ms() - 1);
        assert_eq!(inspect(&s)["task_consent"]["state"], "expired");
        assert_eq!(inspect(&s)["task_consent"]["denial_code"], CONSENT_EXPIRED);
        assert_eq!(
            attempt(&s, &environment, 10).as_deref(),
            Some(CONSENT_EXPIRED)
        );

        edit(&|a| {
            a.expires_at = now_ms() + 60_000;
            a.binding.grant_id = "grant-revoked-and-replaced".into();
        });
        let view = inspect(&s);
        assert_eq!(view["task_consent"]["state"], "binding_mismatch");
        assert!(!view.to_string().contains("grant-revoked-and-replaced"));
        assert_eq!(
            attempt(&s, &environment, 10).as_deref(),
            Some(CONSENT_BINDING_MISMATCH)
        );

        edit(&|a| a.binding.owner.subject = "another-owner".into());
        let view = inspect(&s);
        assert_eq!(view["task_consent"]["state"], "missing");
        assert!(!view.to_string().contains("another-owner"));
        assert_eq!(
            attempt(&s, &environment, 10).as_deref(),
            Some(CONSENT_MISSING)
        );

        let mut p = policy(&path).unwrap().0;
        p.workspace_execution = None;
        fs::write(&path, serde_json::to_vec(&p).unwrap()).unwrap();
        assert_eq!(inspect(&s)["task_consent"]["state"], "missing");
        assert_eq!(
            attempt(&s, &environment, 10).as_deref(),
            Some(CONSENT_MISSING)
        );
    }

    #[tokio::test]
    async fn mid_run_policy_expiry_reports_cancelled_not_launch_failed() {
        let (_temp, s, path) = setup();
        let w = create(&s);
        let environment = authorize(&path, &s, &w);
        let f = upload(&s, &w, b"printf 'started\\n';sleep 30\n");
        let rev = invoke(
            &s,
            Op::Publish {
                workspace_id: w.clone(),
                base_revision: None,
                files: vec![f],
            },
        );
        let job = invoke(
            &s,
            Op::Run {
                request: run(&w, rev["revision"].as_str().unwrap(), &environment),
            },
        );
        let mut p = policy(&path).unwrap().0;
        p.workspace_execution.as_mut().unwrap().authorizations[0].expires_at = now_ms() - 1;
        fs::write(&path, serde_json::to_vec(&p).unwrap()).unwrap();
        let done = wait(&s, &w, job["execution_id"].as_str().unwrap()).await;
        assert_eq!(done["state"], "cancelled");
        assert_eq!(done["reason"], "policy_changed");
    }
}

#[cfg(all(test, unix))]
mod executable_link_tests {
    use super::*;
    #[test]
    fn pinned_system_executables_can_be_hardlinked_but_workspace_contents_cannot() {
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("program");
        let bytes = b"trusted executable bytes";
        fs::write(&original, bytes).unwrap();
        fs::hard_link(&original, temp.path().join("alias")).unwrap();
        assert!(checked_read(&original, 100).is_err());
        assert_eq!(checked_executable(&original, 100).unwrap(), bytes);
    }
}

#[cfg(all(test, unix))]
mod interruption_recovery_tests {
    use super::super::tests::{binding, call, setup};
    use super::tests::{authorize, create, invoke, run, upload, wait};
    use super::*;

    fn publish(s: &Service, w: &str, script: &[u8]) -> String {
        let f = upload(s, w, script);
        invoke(
            s,
            Op::Publish {
                workspace_id: w.into(),
                base_revision: None,
                files: vec![f],
            },
        )["revision"]
            .as_str()
            .unwrap()
            .into()
    }
    fn get(s: &Service, w: &str, id: &str) -> Value {
        invoke(
            s,
            Op::GetExecution {
                workspace_id: w.into(),
                execution_id: id.into(),
            },
        )
    }

    #[tokio::test]
    async fn disconnect_revocation_and_lease_expiry_cancel_with_distinct_reasons() {
        let (_temp, s, path) = setup();
        let w = create(&s);
        let environment = authorize(&path, &s, &w);
        let rev = publish(&s, &w, b"printf 'started\\n';sleep 30\n");

        let request = run(&w, &rev, &environment);
        let started = invoke(
            &s,
            Op::Run {
                request: request.clone(),
            },
        );
        assert_eq!(started["idempotent_replay"], false);
        let id = started["execution_id"].as_str().unwrap().to_owned();
        let live = get(&s, &w, &id);
        assert_eq!(live["state"], "running");
        assert_eq!(live["liveness"], "leased");
        assert!(live["lease_expires_at"].as_i64().unwrap() > now_ms());
        assert_eq!(live["device_id"], binding("grant-a").device_id);
        assert!(live["created_at"].as_i64().unwrap() > 0);
        assert_eq!(live["external_effects"], "in_progress");
        assert_eq!(live["observed_by"], "device");
        assert!(live["reason"].is_null());

        s.stop_connection();
        let done = wait(&s, &w, &id).await;
        assert_eq!(done["state"], "cancelled");
        assert_eq!(done["reason"], "connection_lost");
        assert_eq!(done["liveness"], "terminal");
        assert_eq!(done["external_effects"], "uncertain");
        assert_eq!(done["automatic_retry"], false);
        assert_eq!(done["retry_requires"], "new_idempotency_key");
        // Reconnecting and replaying the exact request reports the original
        // execution; it neither resumes nor restarts the program.
        let replay = invoke(&s, Op::Run { request });
        assert_eq!(replay["execution_id"], id.as_str());
        assert_eq!(replay["idempotent_replay"], true);
        assert_eq!(replay["state"], "cancelled");
        assert_eq!(replay["reason"], "connection_lost");

        let revoked = invoke(
            &s,
            Op::Run {
                request: run(&w, &rev, &environment),
            },
        );
        let revoked_id = revoked["execution_id"].as_str().unwrap().to_owned();
        s.lease(Lease {
            binding: binding("grant-a"),
            preparation_id: revoked_id.clone(),
            plan_digest: revoked["authorization_digest"].as_str().unwrap().into(),
            valid_until: 0,
        })
        .unwrap();
        let done = wait(&s, &w, &revoked_id).await;
        assert_eq!(done["state"], "cancelled");
        assert_eq!(done["reason"], "authority_revoked");

        let expired = invoke(
            &s,
            Op::Run {
                request: run(&w, &rev, &environment),
            },
        );
        let expired_id = expired["execution_id"].as_str().unwrap().to_owned();
        s.0.active.lock().get_mut(&expired_id).unwrap().lease = now_ms() - 1;
        let done = wait(&s, &w, &expired_id).await;
        assert_eq!(done["state"], "cancelled");
        assert_eq!(done["reason"], "authority_lease_expired");

        let explicit = invoke(
            &s,
            Op::Run {
                request: run(&w, &rev, &environment),
            },
        );
        let explicit_id = explicit["execution_id"].as_str().unwrap().to_owned();
        invoke(
            &s,
            Op::CancelExecution {
                workspace_id: w.clone(),
                execution_id: explicit_id.clone(),
            },
        );
        let done = wait(&s, &w, &explicit_id).await;
        assert_eq!(done["reason"], "cancel_requested");
        assert!(s.0.cancel_reasons.lock().is_empty());
    }

    #[tokio::test]
    async fn restart_reports_interrupted_and_never_replays_without_a_new_authorized_key() {
        let (temp, s, path) = setup();
        let w = create(&s);
        let environment = authorize(&path, &s, &w);
        let marker = temp.path().join("effects.log");
        let rev = publish(&s, &w, b"printf x >> \"$1\"\n");
        let mut request = run(&w, &rev, &environment);
        request.args = vec![marker.to_str().unwrap().into()];
        let id = invoke(
            &s,
            Op::Run {
                request: request.clone(),
            },
        )["execution_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(wait(&s, &w, &id).await["state"], "succeeded");
        assert_eq!(fs::read(&marker).unwrap(), b"x");

        // Simulate a crash after the effect but before the terminal write.
        let record_path = s.0.root.join("executions").join(&id);
        let mut record: Execution = read_json(&record_path).unwrap();
        record.state = "running".into();
        write_json(&s.0.root.join("tmp"), &record_path, &record).unwrap();
        let stale = get(&s, &w, &id);
        assert_eq!(stale["state"], "running");
        assert_eq!(stale["liveness"], "unknown");
        drop(s);
        let s = Service::open(temp.path(), path.clone(), None).unwrap();

        let after = get(&s, &w, &id);
        assert_eq!(after["state"], "interrupted");
        assert_eq!(after["reason"], "daemon_restarted");
        assert_eq!(after["external_effects"], "uncertain");
        assert_eq!(after["liveness"], "terminal");
        assert_eq!(after["automatic_retry"], false);

        let replay = invoke(
            &s,
            Op::Run {
                request: request.clone(),
            },
        );
        assert_eq!(replay["execution_id"], id.as_str());
        assert_eq!(replay["idempotent_replay"], true);
        assert_eq!(replay["state"], "interrupted");
        let mut changed = request.clone();
        changed.timeout_seconds += 1;
        let conflict = s.handle(&call(
            binding("grant-a"),
            Operation::Workspace {
                request: Op::Run { request: changed },
            },
        ));
        assert_eq!(
            conflict.error_code.as_deref(),
            Some("execution_identity_conflict")
        );

        let mut p = policy(&path).unwrap().0;
        p.workspace_execution.as_mut().unwrap().authorizations[0].expires_at = now_ms() - 1;
        fs::write(&path, serde_json::to_vec(&p).unwrap()).unwrap();
        let view = effective_access(
            &p,
            &binding("grant-a"),
            &w,
            now_ms(),
            super::ACCOUNT_PERMISSIONS_MODE,
            "builtin",
            false,
        );
        assert_eq!(view["task_consent"]["state"], "expired");
        let mut rerun = request.clone();
        rerun.idempotency_key = uuid::Uuid::new_v4().to_string();
        let refused = s.handle(&call(
            binding("grant-a"),
            Operation::Workspace {
                request: Op::Run {
                    request: rerun.clone(),
                },
            },
        ));
        assert_eq!(
            refused.error_code.as_deref(),
            Some("workspace_execution_consent_expired")
        );
        // An expired grant still may not read results through another binding.
        let foreign = s.handle(&call(
            binding("grant-b"),
            Operation::Workspace {
                request: Op::GetExecution {
                    workspace_id: w.clone(),
                    execution_id: id.clone(),
                },
            },
        ));
        assert!(foreign.error_code.is_some());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(fs::read(&marker).unwrap(), b"x");

        authorize(&path, &s, &w);
        let fresh = invoke(&s, Op::Run { request: rerun });
        assert_ne!(fresh["execution_id"], id.as_str());
        let done = wait(&s, &w, fresh["execution_id"].as_str().unwrap()).await;
        assert_eq!(done["state"], "succeeded");
        assert_eq!(fs::read(&marker).unwrap(), b"xx");
    }

    #[cfg(unix)]
    fn parent_probe_script(marker: &Path, version: &str) -> String {
        format!(
            "#!/bin/sh\n\
if [ -r \"/proc/$PPID/comm\" ]; then\n\
  comm=$(tr -d '\\n' < \"/proc/$PPID/comm\")\n\
else\n\
  comm=$(ps -o comm= -p \"$PPID\" | tr -d ' \\n')\n\
fi\n\
printf '%s\\n' \"$comm\" >> '{marker}'\n\
printf '%s\\n' '{{\"version\":\"{version}\",\"bits\":64,\"arch\":\"{arch}\"}}'\n",
            marker = marker.display(),
            arch = std::env::consts::ARCH,
        )
    }

    #[cfg(unix)]
    fn plant_managed_python(root: &Path, script: &str) {
        let package =
            fintether_runtime::catalog::host_package("python").expect("host python package");
        let dir = root.join("runtimes/v1").join(package.id());
        let exe = dir.join(&package.root).join(&package.executable);
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let receipt = serde_json::json!({
            "schema": 1,
            "package_sha256": package.sha256,
            "executable_sha256": sha(&fs::read(&exe).unwrap()),
        });
        fs::write(
            dir.join("receipt.json"),
            serde_json::to_vec_pretty(&receipt).unwrap(),
        )
        .unwrap();
    }

    #[cfg(unix)]
    fn admit(service: &Service, id: &str, policy_digest: String) -> watch::Receiver<bool> {
        let (cancel, rx) = watch::channel(false);
        service.0.active.lock().insert(
            id.into(),
            Active {
                cancel,
                binding: binding("grant-a"),
                plan_digest: "b".repeat(64),
                lease: now_ms() + 60_000,
                policy_digest,
                hard_expiry: i64::MAX,
            },
        );
        rx
    }

    #[cfg(unix)]
    fn inspect_run(id: &str) -> (Execution, Revision, Resolved) {
        let execution = Execution {
            binding: binding("grant-a"),
            execution_id: id.into(),
            authorization_digest: "a".repeat(64),
            request: Run {
                workspace_id: "ws".into(),
                revision: "rev".into(),
                environment_id: "env".into(),
                action: "run".into(),
                entrypoint: "main.py".into(),
                args: vec![],
                timeout_seconds: 30,
                idempotency_key: "key".into(),
            },
            state: "running".into(),
            updated_at: 0,
            created_at: 0,
            reason: None,
            steps: vec![],
            stdout: None,
            stderr: None,
            logs_truncated: false,
            artifacts: vec![],
            diagnostic: None,
        };
        let revision = Revision {
            revision: "rev".into(),
            base_revision: None,
            files: vec![],
        };
        let resolved = Resolved {
            steps: vec![],
            environment: vec![],
            snapshot_gate: None,
            runtime_language: Some("python".into()),
            run_parent: None,
        };
        (execution, revision, resolved)
    }

    #[cfg(unix)]
    fn write_guarded_policy(path: &Path) {
        fs::write(
            path,
            r#"{"allowed_recipes":["python"],"allow_guarded_workspace":true,"isolation_mode":"finsafe"}"#,
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(unix)]
    struct RefusingInvoker;

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl crate::finsafe::FinSafeInvoker for RefusingInvoker {
        async fn run(
            &self,
            _req: crate::finsafe::FinSafeRunRequest,
            _cancel: watch::Receiver<bool>,
        ) -> anyhow::Result<crate::finsafe::RunOutputV1> {
            anyhow::bail!("finshield invoker unavailable")
        }

        async fn spawn_stdio(
            &self,
            _req: crate::finsafe::FinSafeRunRequest,
        ) -> anyhow::Result<crate::finsafe::FinSafeStdioChild> {
            anyhow::bail!("finshield invoker unavailable")
        }
    }

    #[cfg(unix)]
    impl crate::finsafe::FinSafePolicyMaterializer for RefusingInvoker {
        fn materialize_policy(
            &self,
            _req: &crate::finsafe::FinSafeRunRequest,
        ) -> anyhow::Result<(PathBuf, String)> {
            anyhow::bail!("finshield invoker unavailable")
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guarded_run_inspect_self_test_uses_finsafe_fake() {
        let temp = tempfile::tempdir().unwrap();
        let service = super::super::guarded_boundary::open_guarded_for_test(temp.path());
        let marker = temp.path().join("parents");
        let package = fintether_runtime::catalog::host_package("python").unwrap();
        plant_managed_python(
            &service.0.root,
            &parent_probe_script(&marker, &package.version),
        );
        let path = temp.path().join("policy.json");
        let (_, digest) = policy(&path).unwrap();
        let id = "guarded-inspect";
        let cancel = admit(&service, id, digest);
        let (execution, revision, resolved) = inspect_run(id);
        service
            .execute_workspace(&execution, &service.0.root, &revision, resolved, cancel)
            .await
            .expect("guarded inspect");
        let parents = fs::read_to_string(&marker).unwrap();
        assert_eq!(parents.lines().count(), 1, "{parents}");
        assert!(
            parents.contains("finsafe_fake"),
            "inspect parent was {parents:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guarded_inspect_without_invoker_refuses_without_spawning() {
        let temp = tempfile::tempdir().unwrap();
        let (_account, service, path) = setup();
        let marker = temp.path().join("spawned");
        let package = fintether_runtime::catalog::host_package("python").unwrap();
        let script = format!(
            "#!/bin/sh\nprintf 'spawned\\n' >> '{}'\nprintf '%s\\n' '{{\"version\":\"{}\",\"bits\":64,\"arch\":\"{}\"}}'\n",
            marker.display(),
            package.version,
            std::env::consts::ARCH,
        );
        fs::write(temp.path().join("interpreter"), &script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            temp.path().join("interpreter"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let (_, digest) = policy(&path).unwrap();
        admit(&service, "no-invoker", digest);
        let hooks = runtime_guarded::inspection_hooks(
            &service,
            "no-invoker",
            watch::channel(false).1,
            execution_trace::shared_subprocess_trace(),
        );
        let err = fintether_runtime::prepare_hooks::RuntimePrepareHooks::run_self_test(
            &hooks,
            &temp.path().join("interpreter"),
            &package,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "managed_runtime_integrity_failed");
        assert!(!marker.exists(), "interpreter was spawned");

        let path = temp.path().join("policy.json");
        write_guarded_policy(&path);
        let invoker = Arc::new(RefusingInvoker);
        let service = Service::open(temp.path(), path.clone(), Some(invoker)).unwrap();
        plant_managed_python(&service.0.root, &script);
        let (_, digest) = policy(&path).unwrap();
        let id = "refusing-invoker";
        let cancel = admit(&service, id, digest);
        let (execution, revision, resolved) = inspect_run(id);
        let err = match service
            .execute_workspace(&execution, &service.0.root, &revision, resolved, cancel)
            .await
        {
            Err(err) => err,
            Ok(_) => panic!("guarded inspect without an invoker must fail"),
        };
        assert_eq!(err.to_string(), "managed_runtime_integrity_failed");
        assert!(!marker.exists(), "interpreter was spawned");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn account_run_inspect_still_spawns_the_interpreter() {
        let (_temp, service, path) = setup();
        let marker = _temp.path().join("parents");
        let package = fintether_runtime::catalog::host_package("python").unwrap();
        plant_managed_python(
            &service.0.root,
            &parent_probe_script(&marker, &package.version),
        );
        let (_, digest) = policy(&path).unwrap();
        let id = "account-inspect";
        let cancel = admit(&service, id, digest);
        let (execution, revision, resolved) = inspect_run(id);
        service
            .execute_workspace(&execution, &service.0.root, &revision, resolved, cancel)
            .await
            .expect("account inspect");
        let parents = fs::read_to_string(&marker).unwrap();
        assert_eq!(parents.lines().count(), 1, "{parents}");
        assert!(
            !parents.contains("finsafe_fake"),
            "account inspect parent was {parents:?}"
        );
    }
}
