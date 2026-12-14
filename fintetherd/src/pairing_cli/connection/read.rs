use super::*;
use fintether_agent::hosts::ToolProvider;
use fintether_protocol::{
    owner_read::{ReadCall, ReadResult},
    tool::{ToolCallRequest, ToolIntent},
};
use sha2::Digest;
use std::{collections::HashSet, path::PathBuf};

fn classify_tool_error(err: &anyhow::Error) -> &'static str {
    let s = err.to_string().to_ascii_lowercase();
    if s.contains("content_stale") {
        "content_stale"
    } else if s.contains("symlink") || s.contains("hardlink") || s.contains("escape") {
        "path_refused"
    } else if s.contains("denied") || s.contains("finsafe") || s.contains("policy") {
        "policy_denied"
    } else if s.contains("timed out") || s.contains("timeout") {
        "timed_out"
    } else if s.contains("cancel") {
        "cancelled"
    } else {
        "tool_failed"
    }
}

fn directory_root_id(
    root: &crate::safe_fs::RootDir,
    store: &mut crate::root_ids::RootIdStore,
) -> String {
    #[cfg(unix)]
    {
        if let Ok((dev, ino)) = root.identity() {
            return format!("unix-devino:{dev:x}:{ino:x}");
        }
    }
    store
        .id_for(root.path())
        .unwrap_or_else(|_| "local-root:unavailable".into())
}

// Result data only, scoped to one authenticated connection. Never execution authority.
struct Terminal {
    request_digest: String,
    authorization_digest: String,
    expires_at: i64,
    result: ReadResult,
}
struct Inflight {
    result: std::sync::Arc<std::sync::Mutex<Option<ReadResult>>>,
    expires_at: i64,
    call: ReadCall,
    decision: fintether_protocol::owner_read::ApprovalDecision,
    identity: super::execution_ledger::Identity,
    cancel: tokio::sync::watch::Sender<bool>,
}
pub(super) struct Reader {
    provider: crate::host_tools::HostToolProvider,
    policy: PathBuf,
    data_dir: PathBuf,
    backend: crate::owner_backend::OwnerBackendKind,
    finsafe_cli_version: Option<String>,
    finsafe_invoker: Option<std::sync::Arc<dyn crate::finsafe::FinSafeInvoker>>,
    seen: HashSet<String>,
    terminal: std::collections::HashMap<String, Terminal>,
    write_enabled: bool,
    tools: Option<PathBuf>,
    inflight: std::collections::HashMap<String, Inflight>,
    cancel: tokio::sync::watch::Receiver<bool>,
    #[cfg(feature = "test-hooks")]
    control: Option<tokio::net::UnixStream>,
    paused: std::collections::HashMap<
        String,
        (ReadCall, fintether_protocol::owner_read::NeedsApproval),
    >,
    /// §6.4 GovernanceSource gate. `None` = not configured (§6.1.3, behaviour unchanged).
    /// v1 has no production way to attach one; startup refuses any configured source.
    governance: Option<crate::governance::GovernanceGate>,
    finsafe_policy_dir: Option<PathBuf>,
    root_ids: crate::root_ids::RootIdStore,
}
impl Reader {
    pub(super) fn parse(
        values: Vec<OsString>,
        selection: &crate::owner_backend::OwnerBackendSelection,
        data_dir: &std::path::Path,
    ) -> Result<(Vec<OsString>, Option<Self>)> {
        let (mut root, mut policy, mut write_root, mut tools) = (None, None, None, None);
        #[cfg(feature = "test-hooks")]
        let mut control = None;
        let mut rest = vec![];
        let mut it = values.into_iter();
        while let Some(v) = it.next() {
            if v == "--read-root" {
                anyhow::ensure!(root.is_none(), "duplicate read root");
                root = Some(PathBuf::from(
                    it.next().ok_or_else(|| anyhow!("read root required"))?,
                ));
            } else if v == "--write-root" {
                anyhow::ensure!(write_root.is_none(), "duplicate write root");
                write_root = Some(PathBuf::from(
                    it.next().ok_or_else(|| anyhow!("write root required"))?,
                ));
            } else if v == "--test-execution-control-fd" {
                #[cfg(not(feature = "test-hooks"))]
                bail!("test hooks unavailable");
                #[cfg(feature = "test-hooks")]
                {
                    use std::os::fd::FromRawFd;
                    anyhow::ensure!(control.is_none(), "duplicate control");
                    let fd: i32 = it
                        .next()
                        .ok_or_else(|| anyhow!("control fd required"))?
                        .to_str()
                        .ok_or_else(|| anyhow!("control fd"))?
                        .parse()?;
                    anyhow::ensure!(fd >= 3, "owned control socket required");
                    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
                    anyhow::ensure!(copy >= 0, "control duplicate failed");
                    let socket = unsafe { std::os::unix::net::UnixStream::from_raw_fd(copy) };
                    socket.set_nonblocking(true)?;
                    control = Some(tokio::net::UnixStream::from_std(socket)?);
                }
            } else if v == "--policy-file" {
                anyhow::ensure!(policy.is_none(), "duplicate policy");
                policy = Some(PathBuf::from(
                    it.next().ok_or_else(|| anyhow!("policy required"))?,
                ));
            } else if v == "--tools-file" {
                anyhow::ensure!(tools.is_none(), "duplicate tools file");
                tools = Some(PathBuf::from(
                    it.next().ok_or_else(|| anyhow!("tools file required"))?,
                ));
            } else {
                rest.push(v);
            }
        }
        anyhow::ensure!(
            write_root.is_none() || (root.is_some() && policy.is_some()),
            "write root requires explicit read root and policy"
        );
        let reader = match (root, policy) {
            (None, None) => {
                if selection.kind == crate::owner_backend::OwnerBackendKind::Finsafe {
                    bail!("{}", crate::owner_backend::REFUSAL);
                }
                None
            }
            (Some(root), Some(policy)) => {
                let sandbox = write_root.clone().unwrap_or_else(|| root.clone());
                let policy_dir = crate::daemon_root_layout::default_policy_dir(
                    data_dir,
                    selection.finsafe_policy_dir.as_deref(),
                );
                crate::daemon_root_layout::ensure_sensitive_dirs_outside_tool_roots(
                    &crate::daemon_root_layout::ToolRootLayout {
                        data_dir: data_dir.to_path_buf(),
                        policy_dir: policy_dir.clone(),
                        read_root: root.clone(),
                        write_root: sandbox,
                    },
                )?;
                let (provider, invoker, cli_version) = build_owner_provider(
                    selection,
                    data_dir,
                    root,
                    write_root.clone(),
                    policy_dir,
                )?;
                let r = Self {
                    provider,
                    data_dir: data_dir.to_path_buf(),
                    backend: selection.kind,
                    finsafe_cli_version: cli_version,
                    finsafe_invoker: invoker,
                    write_enabled: write_root.is_some(),
                    tools,
                    inflight: std::collections::HashMap::new(),
                    cancel: tokio::sync::watch::channel(false).1,
                    #[cfg(feature = "test-hooks")]
                    control,
                    policy,
                    seen: HashSet::new(),
                    terminal: std::collections::HashMap::new(),
                    paused: std::collections::HashMap::new(),
                    governance: None,
                    finsafe_policy_dir: selection.finsafe_policy_dir.clone(),
                    root_ids: crate::root_ids::RootIdStore::open(data_dir)?,
                };
                r.policy()?;
                Some(r)
            }
            _ => bail!("explicit read root and policy must be selected together"),
        };
        Ok((rest, reader))
    }
    fn policy_roots(&self) -> crate::finsafe::PolicyRoots {
        let policy_dir = crate::daemon_root_layout::default_policy_dir(
            &self.data_dir,
            self.finsafe_policy_dir.as_deref(),
        );
        crate::finsafe::PolicyRoots::from_daemon_paths(
            self.provider.read_root.path().to_path_buf(),
            self.provider.sandbox_root.path().to_path_buf(),
            self.data_dir.clone(),
            policy_dir,
        )
    }
    pub(super) fn workspace_finsafe_invoker(
        &self,
    ) -> Option<std::sync::Arc<dyn crate::finsafe::FinSafeInvoker>> {
        self.finsafe_invoker.clone()
    }

    fn command_context(&self) -> crate::declared_tools::process::RunCommandContext {
        crate::declared_tools::process::RunCommandContext {
            finsafe: self.finsafe_invoker.clone(),
            policy_roots: self.policy_roots(),
            finsafe_workspace_task: false,
            finsafe_environment_prep: false,
            finsafe_environment_https_fetch: false,
            finsafe_task_network: "none".into(),
        }
    }
    fn finsafe_ledger(&self) -> bool {
        self.backend == crate::owner_backend::OwnerBackendKind::Finsafe
    }
    fn policy(&self) -> Result<crate::approval_modes::PolicyFileApproval> {
        Ok(self.policy_state()?.0)
    }
    fn policy_state(&self) -> Result<(crate::approval_modes::PolicyFileApproval, String)> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&self.policy)?;
        let m = f.metadata()?;
        anyhow::ensure!(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o777 == 0o600
                && m.len() <= 16384,
            "private bounded policy required"
        );
        let mut text = String::new();
        f.take(16385).read_to_string(&mut text)?;
        anyhow::ensure!(text.len() <= 16384, "policy bound");
        let version = format!(
            "sha256:{}:{}{}",
            hex::encode(sha2::Sha256::digest(text.as_bytes())),
            self.tools_version(),
            crate::owner_backend::backend_policy_suffix(
                self.backend,
                self.finsafe_cli_version.as_deref(),
            )
        );
        Ok((
            crate::approval_modes::PolicyFileApproval::from_policy(serde_json::from_str(&text)?),
            version,
        ))
    }
    #[cfg(test)]
    pub(super) fn attach_governance(&mut self, gate: crate::governance::GovernanceGate) {
        self.governance = Some(gate);
    }
    /// Consult governance (§6.1/§6.4). `None` when no source is configured. A configured
    /// source whose canonical target cannot be resolved fails closed (§6.1.2).
    fn governance_outcome(
        &self,
        c: &ReadCall,
        principal: Option<&fintether_protocol::Principal>,
    ) -> Option<crate::governance::GovernanceOutcome> {
        let gate = self.governance.as_ref()?;
        let Ok((target, _, _)) = self.approval_target(c) else {
            return Some(crate::governance::GovernanceOutcome::FailClosed(
                "governance_target_unavailable",
            ));
        };
        Some(gate.evaluate(
            now_ms(),
            &crate::governance::GovernanceRequest {
                tool: &c.tool,
                intent: c.intent,
                args_digest: &c.args_digest,
                target: &target,
                principal,
                device_id: &c.device_id,
                client_id: &c.client_id,
                grant_id: &c.grant_id,
            },
        ))
    }
    fn governance_audit(
        &self,
        dir: &std::path::Path,
        c: &ReadCall,
        outcome: Option<crate::governance::GovernanceOutcome>,
    ) -> Result<()> {
        let (Some(gate), Some(outcome)) = (self.governance.as_ref(), outcome) else {
            return Ok(());
        };
        let s = gate.source();
        super::audit_event(
            dir,
            "governance_decision",
            serde_json::json!({"call_id":c.call_id,"args_digest":c.args_digest,"source_id":s.source_id(),"version":s.version(),"digest":s.digest(),"signer_id":s.signer_id(),"result":outcome.label()}),
        )
    }
    fn governance_forbids(
        &self,
        c: &ReadCall,
        principal: Option<&fintether_protocol::Principal>,
    ) -> bool {
        self.governance_outcome(c, principal)
            .is_some_and(|o| o.forbids())
    }
    pub(super) fn attach_tools(&mut self, path: PathBuf) {
        self.tools.get_or_insert(path);
    }
    fn tools_version(&self) -> String {
        match self.declared_tools() {
            Ok((_, ver)) => ver,
            Err(_) => "builtin-fs-read-v1".into(),
        }
    }
    fn declared_tools(&self) -> Result<(Vec<crate::declared_tools::config::ToolDecl>, String)> {
        let Some(path) = &self.tools else {
            return Ok((vec![], "builtin-fs-read-v1".into()));
        };
        if !path.exists() {
            return Ok((vec![], "builtin-fs-read-v1".into()));
        }
        let (file, ver) = crate::declared_tools::config::load_tools_file(path)?;
        Ok((
            file.tools
                .into_iter()
                .filter(|t| t.kind == crate::declared_tools::config::ToolKind::Command)
                .collect(),
            ver,
        ))
    }
    fn find_declared(
        &self,
        name: &str,
        intent: ToolIntent,
    ) -> Result<crate::declared_tools::config::ToolDecl> {
        self.declared_tools()?
            .0
            .into_iter()
            .find(|t| t.name == name && t.intent == intent)
            .ok_or_else(|| anyhow!("declared tool unavailable"))
    }
    fn sanitize_summary(summary: String) -> String {
        summary
            .chars()
            .filter(|c| !c.is_control())
            .take(1024)
            .collect()
    }
    fn command_argv(
        &self,
        c: &ReadCall,
    ) -> Result<(crate::declared_tools::config::ToolDecl, Vec<String>)> {
        let decl = self.find_declared(&c.tool, c.intent)?;
        crate::declared_tools::schema::validate_arguments(&decl.input_schema, &c.arguments.json())
            .map_err(|e| anyhow!(e))?;
        let rest =
            crate::declared_tools::process::resolve_argv(&decl.args_template, &c.arguments.json())?;
        let mut argv = vec![decl.command.clone()];
        argv.extend(rest);
        Ok((decl, argv))
    }
    fn approval_target(
        &self,
        c: &ReadCall,
    ) -> Result<(fintether_protocol::owner_read::ApprovalTarget, String, bool)> {
        if c.valid_file_operation() {
            let request = ToolCallRequest {
                call_id: c.call_id.clone(),
                tool: c.tool.clone(),
                arguments: c.arguments.json(),
                intent: c.intent,
                deadline_unix_ms: Some(c.expires_at),
                tenant: None,
                caller_user_id: None,
                report_task_on_deny: false,
            };
            let summary = Self::sanitize_summary(
                self.provider
                    .approval_summary(&request)
                    .ok_or_else(|| anyhow!("approval detail unavailable"))?,
            );
            let value = crate::safe_fs::normalize_relative(&c.arguments.path)?
                .to_string_lossy()
                .into_owned();
            Ok((
                fintether_protocol::owner_read::ApprovalTarget::path(value),
                summary,
                false,
            ))
        } else {
            let (decl, argv) = self.command_argv(c)?;
            let summary = Self::sanitize_summary(format!(
                "tool={} intent={:?} cmd={}",
                c.tool,
                decl.intent,
                argv.join(" ")
            ));
            Ok((
                fintether_protocol::owner_read::ApprovalTarget::argv(&argv),
                summary,
                decl.long_running,
            ))
        }
    }
    fn accepted_result(&self, c: &ReadCall) -> Result<ReadResult> {
        Ok(ReadResult {
            call_id: c.call_id.clone(),
            request_digest: c.digest()?,
            result: Some(serde_json::json!({"status":"accepted"})),
            error_code: None,
            approval: None,
        })
    }
    pub(super) async fn descriptor(&self) -> Result<fintether_protocol::tool::ToolDescriptor> {
        self.provider
            .list_tools()
            .await?
            .into_iter()
            .find(|t| t.name == "fs_read" && t.intent == ToolIntent::Read)
            .ok_or_else(|| anyhow!("read tool unavailable"))
    }
    pub(super) async fn descriptors(
        &self,
    ) -> Result<Vec<fintether_protocol::tool::ToolDescriptor>> {
        let mut tools = vec![self.descriptor().await?];
        if self.write_enabled {
            tools.push(
                self.provider
                    .list_tools()
                    .await?
                    .into_iter()
                    .find(|t| {
                        t.name == "fs_write" && t.intent == ToolIntent::Write && !t.long_running
                    })
                    .ok_or_else(|| anyhow!("write tool unavailable"))?,
            );
        }
        if let Ok((declared, _)) = self.declared_tools() {
            for d in declared {
                tools.push(fintether_protocol::tool::ToolDescriptor {
                    name: d.name,
                    description: d.description,
                    intent: d.intent,
                    input_schema: d.input_schema,
                    long_running: d.long_running,
                });
            }
        }
        Ok(tools)
    }
    pub(super) fn workspace_roots_for_hello(&mut self) -> fintether_protocol::DeviceWorkspaceRoots {
        let read_root = self.provider.read_root.path().display().to_string();
        let read_root_id = directory_root_id(&self.provider.read_root, &mut self.root_ids);
        let (write_root, write_root_id) = if self.write_enabled {
            (
                Some(self.provider.sandbox_root.path().display().to_string()),
                Some(directory_root_id(
                    &self.provider.sandbox_root,
                    &mut self.root_ids,
                )),
            )
        } else {
            (None, None)
        };
        fintether_protocol::DeviceWorkspaceRoots {
            read_root,
            read_root_id,
            write_root,
            write_root_id,
        }
    }

    /// Paths the owner configured for this process. Printed before any tool call.
    pub(super) fn shared_directory_notice(&self) -> String {
        let read = self.provider.read_root.path().display();
        if self.write_enabled {
            format!(
                "shared read directory {read}; shared write directory {} (writes still need exact owner approval)",
                self.provider.sandbox_root.path().display()
            )
        } else {
            format!("shared read directory {read}; no write directory configured")
        }
    }
    fn rooted(&self, c: &ReadCall) -> bool {
        if c.valid_declared_operation() {
            self.command_argv(c).is_ok()
        } else if c.tool == "fs_read" {
            crate::safe_fs::file_size(&self.provider.read_root, &c.arguments.path).is_ok()
        } else {
            self.write_enabled
                && c.valid_file_operation()
                && crate::safe_fs::check_write(&self.provider.sandbox_root, &c.arguments.path)
                    .is_ok()
        }
    }
    /// Only live process memory survives transport loss. Never reconstruct a pause.
    pub(super) fn reconnect_pauses(&mut self) -> Vec<String> {
        self.paused.retain(|_, (_, a)| a.expires_at >= now_ms());
        // Session-bound memo is not authority in a new signed session.
        self.terminal.clear();
        let mut ids: Vec<_> = self
            .paused
            .values()
            .map(|(_, a)| a.request_id.clone())
            .collect();
        ids.sort();
        ids
    }
    /// Hostile or unparseable signed decisions must not leave a pause slot reserved.
    pub(super) fn refuse_parsed_decision(
        &mut self,
        call: &fintether_protocol::owner_read::ReadCall,
        dir: &std::path::Path,
    ) -> Result<()> {
        if let Some((_, needs)) = self.paused.remove(&call.call_id) {
            super::audit_event(
                dir,
                "approval_decision",
                serde_json::json!({
                    "request_id": needs.request_id,
                    "call_id": call.call_id,
                    "args_digest": call.args_digest,
                    "result": "approval_denied",
                }),
            )?;
        }
        Ok(())
    }

    pub(super) fn cancel_paused(
        &mut self,
        c: &fintether_protocol::owner_read::CancelCall,
        dir: &std::path::Path,
    ) -> Result<bool> {
        let Some((old, a)) = self.paused.get(&c.call_id) else {
            return Ok(false);
        };
        if !c.binds(old) {
            super::audit_event(
                dir,
                "cancel_refused",
                serde_json::json!({"reason":"paused_operation_binding_refused"}),
            )?;
            anyhow::bail!("paused cancel binding");
        }
        super::audit_event(
            dir,
            "paused_cancelled",
            serde_json::json!({"request_id":a.request_id,"call_id":old.call_id,"args_digest":old.args_digest}),
        )?;
        self.paused.remove(&c.call_id);
        Ok(true)
    }
    /// Best-effort cancel of a spawned long-running command after `accepted`.
    /// The request-scoped cancel sender is already gone by then.
    pub(super) fn cancel_inflight(
        &mut self,
        c: &fintether_protocol::owner_read::CancelCall,
        dir: &std::path::Path,
    ) -> Result<bool> {
        let Some(job) = self.inflight.get(&c.call_id) else {
            return Ok(false);
        };
        if !c.binds(&job.call) {
            super::audit_event(
                dir,
                "cancel_refused",
                serde_json::json!({"reason":"inflight_operation_binding_refused"}),
            )?;
            anyhow::bail!("inflight cancel binding");
        }
        let _ = job.cancel.send(true);
        super::audit_event(
            dir,
            "cancel_received",
            serde_json::json!({"call_id":job.call.call_id,"args_digest":job.call.args_digest}),
        )?;
        Ok(true)
    }
    pub(super) fn arm_cancel(&mut self, cancel: tokio::sync::watch::Receiver<bool>) {
        self.cancel = cancel;
    }
    fn cancelled(&self) -> bool {
        *self.cancel.borrow()
    }
    fn cancelled_result(
        &self,
        c: &ReadCall,
        dir: &std::path::Path,
        after_effect: bool,
    ) -> Result<ReadResult> {
        super::audit_event(
            dir,
            "execution_cancelled",
            serde_json::json!({"call_id":c.call_id,"args_digest":c.args_digest,"phase":if after_effect {"after_effect"}else{"before_effect"},"effect_may_have_occurred":after_effect}),
        )?;
        Ok(ReadResult {
            call_id: c.call_id.clone(),
            request_digest: c.digest()?,
            result: None,
            error_code: Some("cancelled".into()),
            approval: None,
        })
    }
    pub(super) async fn checkpoint(&mut self, _stage: &str, _c: &ReadCall) -> Result<()> {
        #[cfg(test)]
        if let Some(wait) = super::super::a17_support::checkpoint(_stage, &_c.call_id) {
            let mut cancel = self.cancel.clone();
            if !*cancel.borrow() {
                tokio::select! {
                    released=tokio::time::timeout(Duration::from_secs(10),wait)=>{
                        anyhow::ensure!(
                            released.map_err(|_| anyhow!("execution barrier timed out"))?.unwrap_or(false),
                            "execution barrier refused"
                        );
                    },
                    _=cancel.changed()=>{}
                }
            }
        }
        #[cfg(feature = "test-hooks")]
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut cancel = self.cancel.clone();
            if *cancel.borrow() {
                return Ok(());
            }
            if let Some(socket) = self.control.as_mut() {
                tokio::select! {
                    result=tokio::time::timeout(Duration::from_secs(10),async {
                        socket.write_all(format!("{}\n",_stage).as_bytes()).await?;
                        let mut response=[0u8;1];socket.read_exact(&mut response).await?;
                        anyhow::ensure!(response==[b'G'],"execution barrier refused");Ok::<_,anyhow::Error>(())
                    })=>{result??;},
                    _=cancel.changed()=>{}
                }
            }
        }
        Ok(())
    }
    fn memo_terminal(
        &mut self,
        c: &ReadCall,
        authorization_digest: String,
        expires_at: i64,
        result: ReadResult,
    ) -> Result<()> {
        self.terminal.retain(|_, v| v.expires_at >= now_ms());
        anyhow::ensure!(
            self.terminal.len() < 256 || self.terminal.contains_key(&c.call_id),
            "terminal cache bound"
        );
        anyhow::ensure!(
            result.matches(c) && result.approval.is_none(),
            "terminal result required"
        );
        self.terminal.insert(
            c.call_id.clone(),
            Terminal {
                request_digest: c.digest()?,
                authorization_digest,
                expires_at,
                result,
            },
        );
        Ok(())
    }
    fn durable_context(&self, i: &super::execution_ledger::Identity) -> Result<String> {
        Ok(hex::encode(sha2::Sha256::digest(serde_json::to_vec(&(
            &i.owner,
            &i.origin,
            &i.device_id,
            &i.device_key,
            &i.gateway_key,
            self.provider.read_root.path(),
            self.provider.read_root.identity()?,
            self.provider.sandbox_root.path(),
            self.provider.sandbox_root.identity()?,
            self.write_enabled,
        ))?)))
    }
    fn durable_authorization(
        &self,
        c: &ReadCall,
        d: &fintether_protocol::owner_read::ApprovalDecision,
        i: &super::execution_ledger::Identity,
    ) -> Result<String> {
        Ok(hex::encode(sha2::Sha256::digest(serde_json::to_vec(&(
            self.durable_context(i)?,
            c,
            d,
        ))?)))
    }
    fn save_approved(
        &mut self,
        c: &ReadCall,
        d: &fintether_protocol::owner_read::ApprovalDecision,
        i: &super::execution_ledger::Identity,
        dir: &std::path::Path,
        expires: i64,
        result: ReadResult,
    ) -> Result<()> {
        super::terminal_results::put(
            dir,
            self.durable_context(i)?,
            self.durable_authorization(c, d, i)?,
            expires,
            result.clone(),
        )?;
        let authorization_digest =
            hex::encode(sha2::Sha256::digest(serde_json::to_vec(&(c, d, i))?));
        self.memo_terminal(c, authorization_digest, expires, result)
    }
    #[allow(clippy::too_many_arguments)]
    async fn start_long_running(
        &mut self,
        c: &ReadCall,
        d: &fintether_protocol::owner_read::ApprovalDecision,
        identity: &super::execution_ledger::Identity,
        dir: &std::path::Path,
        expires_at: i64,
        ticket: super::execution_ledger::Ticket,
        device: &str,
        decl: crate::declared_tools::config::ToolDecl,
        argv: Vec<String>,
    ) -> Result<ReadResult> {
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let written = slot.clone();
        // Perform on this task first only if already cancelled; otherwise spawn.
        let _call = c.clone();
        let device = device.to_string();
        let dir = dir.to_path_buf();
        // Reader is not shared; run the command with cloned cancellation and
        // a one-shot execution that writes the terminal result for recover().
        let (cancel_tx, cancel) = tokio::sync::watch::channel(*self.cancel.borrow());
        let rest = argv.get(1..).unwrap_or(&[]).to_vec();
        let ctx = self.command_context();
        let digest = c.digest()?;
        let call_id = c.call_id.clone();
        let grant = c.grant_id.clone();
        let tool = c.tool.clone();
        let args_digest = c.args_digest.clone();
        tokio::spawn(async move {
            let res =
                crate::declared_tools::process::run_command_tool(&decl, rest, cancel, &ctx).await;
            let (value, code, cancelled) = match &res {
                Ok(r) if r.value.get("cancelled").and_then(|v| v.as_bool()) == Some(true) => {
                    (None, Some("cancelled"), true)
                }
                Ok(r) if r.timed_out => (None, Some("timed_out"), false),
                Ok(r) if r.exit_code != 0 => (None, Some("command_failed"), false),
                Ok(r) => {
                    let value = crate::declared_tools::process::without_exec_meta(r.value.clone());
                    match serde_json::to_vec(&value) {
                        Ok(b) if b.len() <= 4096 => (Some(value), None, false),
                        Ok(_) => (None, Some("result_too_large"), false),
                        Err(_) => (None, Some("tool_failed"), false),
                    }
                }
                Err(e) => (None, Some(classify_tool_error(e)), false),
            };
            let _ = ticket.finish(value.is_some());
            let result = ReadResult {
                call_id: call_id.clone(),
                request_digest: digest,
                result: value,
                error_code: code.map(str::to_owned),
                approval: None,
            };
            let _ = super::audit_event(
                &dir,
                "tool_result",
                serde_json::json!({"call_id":call_id,"device_id":device,"args_digest":args_digest,"result":result.error_code.as_deref().unwrap_or("succeeded"),"grant_id":format!("id:{grant}"),"tool":tool,"cancelled":cancelled}),
            );
            if let Ok(mut g) = written.lock() {
                *g = Some(result);
            }
        });
        self.inflight.insert(
            c.call_id.clone(),
            Inflight {
                result: slot,
                expires_at,
                call: c.clone(),
                decision: d.clone(),
                identity: identity.clone(),
                cancel: cancel_tx,
            },
        );
        self.accepted_result(c)
    }
    fn take_inflight(
        &mut self,
        c: &ReadCall,
        d: &fintether_protocol::owner_read::ApprovalDecision,
        i: &super::execution_ledger::Identity,
    ) -> Option<Option<ReadResult>> {
        let job = self.inflight.get(&c.call_id)?;
        if job.call.digest().ok()? != c.digest().ok()?
            || job.decision.request_id != d.request_id
            || job.decision.nonce != d.nonce
            || job.identity.device_id != i.device_id
        {
            return Some(None); // treat mismatch as still bound but unreadable; do not release
        }
        let done = job.result.lock().ok()?.clone();
        if let Some(result) = done {
            self.inflight.remove(&c.call_id);
            Some(Some(result))
        } else if now_ms() > job.expires_at {
            self.inflight.remove(&c.call_id);
            Some(Some(ReadResult {
                call_id: c.call_id.clone(),
                request_digest: c.digest().ok()?,
                result: None,
                error_code: Some("timed_out".into()),
                approval: None,
            }))
        } else {
            Some(None)
        }
    }
    pub(super) fn recover(
        &mut self,
        c: &ReadCall,
        d: &fintether_protocol::owner_read::ApprovalDecision,
        i: &super::execution_ledger::Identity,
        dir: &std::path::Path,
    ) -> Result<ReadResult> {
        anyhow::ensure!(
            c.valid(&i.device_id, c.expires_at.saturating_sub(1)),
            "bounded recovery call"
        );
        if !super::owner_grant_signer::allows(dir, d, &i.device_id, now_ms()) {
            super::audit_event(
                dir,
                "approval_decision",
                serde_json::json!({
                    "request_id": d.request_id,
                    "call_id": c.call_id,
                    "args_digest": c.args_digest,
                    "result": "approval_denied",
                }),
            )?;
            return Ok(ReadResult {
                call_id: c.call_id.clone(),
                request_digest: c.digest()?,
                result: None,
                error_code: Some("approval_denied".into()),
                approval: None,
            });
        }
        if let Some(done) = self.take_inflight(c, d, i) {
            if let Some(result) = done {
                self.save_approved(c, d, i, dir, d.expires_at, result.clone())?;
                return Ok(result);
            }
            return self.accepted_result(c);
        }
        if self.memo_permitted(c, Some(&i.owner)) {
            if let Some(result) = super::terminal_results::get(
                dir,
                &self.durable_context(i)?,
                &self.durable_authorization(c, d, i)?,
                c,
            )? {
                super::audit_event(
                    dir,
                    "terminal_data_recovered",
                    serde_json::json!({"call_id":c.call_id,"args_digest":c.args_digest}),
                )?;
                return Ok(result);
            }
        }
        Ok(ReadResult {
            call_id: c.call_id.clone(),
            request_digest: c.digest()?,
            result: None,
            error_code: Some("cancelled".into()),
            approval: None,
        })
    }
    pub(super) fn ack(
        &self,
        ack: &fintether_protocol::owner_read::ResultAck,
        i: &super::execution_ledger::Identity,
        dir: &std::path::Path,
    ) -> Result<()> {
        super::terminal_results::ack(dir, &self.durable_context(i)?, ack)?;
        super::audit_event(
            dir,
            "terminal_data_acked",
            serde_json::json!({"call_id":ack.call_id,"request_digest":ack.request_digest}),
        )
    }
    fn memo_permitted(
        &self,
        c: &ReadCall,
        principal: Option<&fintether_protocol::Principal>,
    ) -> bool {
        self.rooted(c)
            && self.policy().is_ok_and(|p| p.permits_intent(c.intent))
            && !self.governance_forbids(c, principal)
    }
    pub(super) async fn execute(
        &mut self,
        c: &ReadCall,
        device: &str,
        dir: &std::path::Path,
        principal: Option<&fintether_protocol::Principal>,
    ) -> Result<ReadResult> {
        self.terminal.retain(|_, v| v.expires_at >= now_ms());
        if let Some(v) = self.terminal.get(&c.call_id) {
            if c.valid(device, c.expires_at.saturating_sub(1))
                && v.request_digest == c.digest()?
                && self.memo_permitted(c, principal)
            {
                super::audit_event(
                    dir,
                    "terminal_result_cached",
                    serde_json::json!({"call_id":c.call_id,"args_digest":c.args_digest,"result":"cached_terminal"}),
                )?;
                return Ok(v.result.clone());
            }
        }
        self.paused.retain(|_, (_, a)| a.expires_at >= now_ms());
        if let Some((old, needs)) = self.paused.get(&c.call_id) {
            anyhow::ensure!(
                old.digest()? == c.digest()?,
                "paused call cannot be rebound"
            );
            return Ok(ReadResult {
                call_id: c.call_id.clone(),
                request_digest: c.digest()?,
                result: None,
                error_code: None,
                approval: Some(needs.clone()),
            });
        }
        let policy_state = self.policy_state();
        let code;
        let value = None;
        let refused = if !c.valid(device, now_ms()) {
            Some("invalid_request")
        } else if self.seen.len() >= 256 || !self.seen.insert(c.call_id.clone()) {
            Some("replayed_call")
        } else if !self.rooted(c) {
            Some("read_refused")
        } else {
            None
        };
        // §6.1: governance is consulted before the local pause/perform split and
        // before any side effect; deny or fail-closed denies every call, reads included.
        let governance = if refused.is_none() {
            let g = self.governance_outcome(c, principal);
            self.governance_audit(dir, c, g)?;
            g
        } else {
            None
        };
        if refused.is_some() {
            code = refused;
        } else if governance.is_some_and(|o| o.forbids()) {
            code = Some("policy_denied");
        } else if policy_state.as_ref().is_ok_and(|(p, _)| {
            p.permits_intent(c.intent)
                && (c.intent == ToolIntent::Write
                    || !p.permits_unprompted_read()
                    || governance == Some(crate::governance::GovernanceOutcome::RequireApproval))
        }) {
            use fintether_protocol::owner_read::NeedsApproval;
            if self.paused.len() >= 16 {
                code = Some("approval_limit");
            } else {
                let version = policy_state
                    .as_ref()
                    .map_err(|_| anyhow!("policy unavailable"))?
                    .1
                    .clone();
                let (target, summary, long_running) = self.approval_target(c)?;
                let needs = NeedsApproval {
                    request_id: ulid::Ulid::new().to_string(),
                    device_id: c.device_id.clone(),
                    call_id: c.call_id.clone(),
                    tool: c.tool.clone(),
                    intent: c.intent,
                    args_digest: c.args_digest.clone(),
                    policy_version: version,
                    summary,
                    target,
                    long_running,
                    expires_at: now_ms() + 600000,
                    nonce: hex::encode(rand::random::<[u8; 16]>()),
                };
                anyhow::ensure!(needs.binds(c), "bounded canonical approval required");
                super::audit_event(
                    dir,
                    "needs_approval",
                    serde_json::json!({"request_id":needs.request_id,"call_id":c.call_id,"args_digest":c.args_digest}),
                )?;
                self.paused
                    .insert(c.call_id.clone(), (c.clone(), needs.clone()));
                return Ok(ReadResult {
                    call_id: c.call_id.clone(),
                    request_digest: c.digest()?,
                    result: None,
                    error_code: None,
                    approval: Some(needs),
                });
            }
        } else if !policy_state
            .as_ref()
            .is_ok_and(|(p, _)| c.intent == ToolIntent::Read && p.permits_unprompted_read())
        {
            code = Some("policy_denied");
        } else {
            return self.perform(c, device, dir, c.expires_at).await;
        }
        if value.is_some() {
            super::audit_event(
                dir,
                "tool_call",
                serde_json::json!({"request_id":c.call_id,"call_id":c.call_id,"grant_id":format!("id:{}",c.grant_id),"device_id":device,"tool":c.tool,"args_digest":c.args_digest}),
            )?;
        }
        let result = ReadResult {
            call_id: c.call_id.clone(),
            request_digest: c.digest()?,
            result: value,
            error_code: code.map(str::to_string),
            approval: None,
        };
        super::audit_event(
            dir,
            "tool_result",
            serde_json::json!({"request_id":c.call_id,"call_id":c.call_id,"grant_id":format!("id:{}",c.grant_id),"device_id":device,"args_digest":c.args_digest,"result":result.error_code.as_deref().unwrap_or("succeeded")}),
        )?;
        Ok(result)
    }
    async fn perform(
        &self,
        c: &ReadCall,
        device: &str,
        dir: &std::path::Path,
        deadline: i64,
    ) -> Result<ReadResult> {
        let mut code = None;
        let mut value = None;
        if c.valid_file_operation() {
            self.descriptor().await?;
        } else {
            let _ = self.command_argv(c)?;
        }
        super::audit_event(
            dir,
            "tool_admission",
            serde_json::json!({"request_id":c.call_id,"call_id":c.call_id,"grant_id":format!("id:{}",c.grant_id),"client_id_digest":format!("sha256:{}",hex::encode(sha2::Sha256::digest([b"cimd-client\0".as_slice(),c.client_id.as_bytes()].concat()))),"device_id":device,"tool":c.tool,"args_digest":c.args_digest}),
        )?;
        if c.valid_declared_operation() {
            let (decl, argv) = self.command_argv(c)?;
            return self
                .perform_declared(c, device, dir, deadline, decl, argv)
                .await;
        }
        let request = ToolCallRequest {
            call_id: c.call_id.clone(),
            tool: c.tool.clone(),
            arguments: c.arguments.json(),
            intent: c.intent,
            deadline_unix_ms: Some(deadline),
            tenant: None,
            caller_user_id: None,
            report_task_on_deny: false,
        };
        if self.cancelled() {
            return self.cancelled_result(c, dir, false);
        }
        let mut exec_audit = None;
        match self.provider.call_tool(&request, self.cancel.clone()).await {
            Ok(mut v) => {
                if let Some(obj) = v.as_object_mut() {
                    if let Some(exec) = obj.remove("__fintether_exec") {
                        exec_audit = Some(exec);
                    }
                }
                if serde_json::to_vec(&v)?.len() <= 4096 {
                    value = Some(v);
                } else {
                    code = Some("result_too_large");
                }
            }
            Err(e) => code = Some(classify_tool_error(&e)),
        }
        if value.is_some() {
            let mut audit = serde_json::json!({"request_id":c.call_id,"call_id":c.call_id,"device_id":device,"grant_id":format!("id:{}",c.grant_id),"tool":c.tool,"args_digest":c.args_digest,"execution_backend":self.backend.label()});
            if let Some(exec) = exec_audit {
                if let Some(be) = exec.get("execution_backend") {
                    audit["tool_execution_backend"] = be.clone();
                }
                if let Some(sb) = exec.get("selected_backend") {
                    audit["selected_backend"] = sb.clone();
                }
                if let Some(pd) = exec.get("policy_digest") {
                    audit["policy_digest"] = pd.clone();
                }
                if let Some(rc) = exec.get("resolved_command") {
                    audit["resolved_command"] = rc.clone();
                }
            }
            super::audit_event(dir, "tool_call", audit)?;
        }
        super::audit_event(
            dir,
            "tool_result",
            serde_json::json!({"call_id":c.call_id,"device_id":device,"args_digest":c.args_digest,"result":code.unwrap_or("succeeded"),"execution_backend":self.backend.label()}),
        )?;
        Ok(ReadResult {
            call_id: c.call_id.clone(),
            request_digest: c.digest()?,
            result: value,
            error_code: code.map(str::to_owned),
            approval: None,
        })
    }
    async fn perform_declared(
        &self,
        c: &ReadCall,
        device: &str,
        dir: &std::path::Path,
        deadline: i64,
        decl: crate::declared_tools::config::ToolDecl,
        argv: Vec<String>,
    ) -> Result<ReadResult> {
        let rest = argv.get(1..).unwrap_or(&[]).to_vec();
        let ctx = self.command_context();
        let _ = deadline;
        let res = crate::declared_tools::process::run_command_tool(
            &decl,
            rest,
            self.cancel.clone(),
            &ctx,
        )
        .await;
        let (value, code) = match res {
            Ok(r) if r.value.get("cancelled").and_then(|v| v.as_bool()) == Some(true) => {
                return self.cancelled_result(c, dir, true);
            }
            Ok(r) if r.timed_out => (None, Some("timed_out")),
            Ok(r) if r.exit_code != 0 => (None, Some("command_failed")),
            Ok(r) => {
                let value = crate::declared_tools::process::without_exec_meta(r.value);
                if serde_json::to_vec(&value)?.len() <= 4096 {
                    (Some(value), None)
                } else {
                    (None, Some("result_too_large"))
                }
            }
            Err(e) => (None, Some(classify_tool_error(&e))),
        };
        if value.is_some() {
            super::audit_event(
                dir,
                "tool_call",
                serde_json::json!({"request_id":c.call_id,"call_id":c.call_id,"device_id":device,"grant_id":format!("id:{}",c.grant_id),"tool":c.tool,"args_digest":c.args_digest,"execution_backend":self.backend.label()}),
            )?;
        }
        super::audit_event(
            dir,
            "tool_result",
            serde_json::json!({"call_id":c.call_id,"device_id":device,"args_digest":c.args_digest,"result":code.unwrap_or("succeeded"),"execution_backend":self.backend.label()}),
        )?;
        Ok(ReadResult {
            call_id: c.call_id.clone(),
            request_digest: c.digest()?,
            result: value,
            error_code: code.map(str::to_owned),
            approval: None,
        })
    }
    pub(super) async fn decide(
        &mut self,
        c: &ReadCall,
        d: &fintether_protocol::owner_read::ApprovalDecision,
        identity: &super::execution_ledger::Identity,
        dir: &std::path::Path,
    ) -> Result<ReadResult> {
        let device = identity.device_id.as_str();
        anyhow::ensure!(
            c.valid(device, c.expires_at.saturating_sub(1)),
            "bounded read context required"
        );
        if !super::owner_grant_signer::allows(dir, d, device, now_ms()) {
            super::audit_event(
                dir,
                "approval_decision",
                serde_json::json!({
                    "request_id": d.request_id,
                    "call_id": c.call_id,
                    "args_digest": c.args_digest,
                    "result": "approval_denied",
                }),
            )?;
            return Ok(ReadResult {
                call_id: c.call_id.clone(),
                request_digest: c.digest()?,
                result: None,
                error_code: Some("approval_denied".into()),
                approval: None,
            });
        }
        let authorization_digest =
            hex::encode(sha2::Sha256::digest(serde_json::to_vec(&(c, d, identity))?));
        self.terminal.retain(|_, v| v.expires_at >= now_ms());
        if let Some(v) = self.terminal.get(&c.call_id) {
            if v.request_digest == c.digest()?
                && v.authorization_digest == authorization_digest
                && self.memo_permitted(c, Some(&identity.owner))
            {
                super::audit_event(
                    dir,
                    "terminal_result_cached",
                    serde_json::json!({"call_id":c.call_id,"args_digest":c.args_digest,"result":"cached_terminal"}),
                )?;
                return Ok(v.result.clone());
            }
        }
        let mut cache_until = None;
        let mut code = "approval_denied";
        let mut decision_request_id = None;
        if let Some((old, a)) = self.paused.get(&c.call_id).cloned() {
            decision_request_id = Some(a.request_id.clone());
            if old.digest()? == c.digest()? && !d.binds(&a) {
                // Hostile or mismatched signed decisions must release the pause slot.
                self.paused.remove(&c.call_id);
                super::audit_event(
                    dir,
                    "approval_decision",
                    serde_json::json!({
                        "request_id": a.request_id,
                        "call_id": c.call_id,
                        "args_digest": c.args_digest,
                        "result": "approval_denied",
                    }),
                )?;
                return Ok(ReadResult {
                    call_id: c.call_id.clone(),
                    request_digest: c.digest()?,
                    result: None,
                    error_code: Some("approval_denied".into()),
                    approval: None,
                });
            }
            if old.digest()? == c.digest()?
                && d.binds(&a)
                && d.decided_at <= now_ms().saturating_add(60000)
            {
                // Consume before any effect. No durable pause/automatic retry across process loss.
                self.paused.remove(&c.call_id);
                cache_until = Some(a.expires_at);
                code = if now_ms() > a.expires_at {
                    "timed_out"
                } else if d.decision != "approve" {
                    "approval_denied"
                } else {
                    "approval_stale"
                };
                let policy = self.policy_state();
                let permitted = policy
                    .as_ref()
                    .is_ok_and(|(p, _)| p.permits_intent(c.intent));
                let current = self.approval_target(c).ok();
                let target_ok = current.as_ref().is_some_and(|(t, _, _)| t == &a.target);
                let rooted = self.rooted(c);
                // R7 drift: re-run governance; deny/fail-closed now → approval_stale.
                let governance = self.governance_outcome(c, Some(&identity.owner));
                self.governance_audit(dir, c, governance)?;
                let permitted = permitted && !governance.is_some_and(|o| o.forbids());
                if now_ms() <= a.expires_at
                    && d.decision == "approve"
                    && permitted
                    && rooted
                    && target_ok
                {
                    super::audit_event(
                        dir,
                        "approval_decision",
                        serde_json::json!({"request_id":a.request_id,"call_id":c.call_id,"args_digest":c.args_digest,"result":"approved"}),
                    )?;
                    let version = policy
                        .as_ref()
                        .map_err(|_| anyhow!("private policy unavailable"))?
                        .1
                        .as_str();
                    let claim = if c.valid_file_operation() {
                        super::execution_ledger::Claim::approved_file(
                            identity,
                            c,
                            d,
                            &a,
                            if c.intent == ToolIntent::Write {
                                self.provider.sandbox_root.path()
                            } else {
                                self.provider.read_root.path()
                            },
                            version,
                            self.finsafe_ledger(),
                        )
                    } else {
                        super::execution_ledger::Claim::approved_command(
                            identity,
                            c,
                            d,
                            &a,
                            version,
                            self.finsafe_ledger(),
                        )
                    }?;
                    self.checkpoint("before_claim", c).await?;
                    if self.cancelled() {
                        return self.cancelled_result(c, dir, false);
                    }
                    let ticket = match super::execution_ledger::begin(dir, claim) {
                        Ok(t) => t,
                        Err(e) => {
                            super::audit_event(
                                dir,
                                "execution_refused",
                                serde_json::json!({"call_id":c.call_id,"request_id":a.request_id,"result":e.code()}),
                            )?;
                            return Ok(ReadResult {
                                call_id: c.call_id.clone(),
                                request_digest: c.digest()?,
                                result: None,
                                error_code: Some(e.code().into()),
                                approval: None,
                            });
                        }
                    };
                    self.checkpoint("after_claim", c).await?;
                    if self.cancelled() {
                        ticket.finish(false)?;
                        let result = self.cancelled_result(c, dir, false)?;
                        self.save_approved(c, d, identity, dir, a.expires_at, result.clone())?;
                        return Ok(result);
                    }
                    if !self.rooted(c)
                        || !self.policy()?.permits_intent(c.intent)
                        || self.governance_forbids(c, Some(&identity.owner))
                        || now_ms() > a.expires_at
                    {
                        ticket.finish(false)?;
                        bail!("authorization changed before effect");
                    }
                    // Re-resolve immediately before execute. A tools.toml reload can
                    // change argv without changing arguments or args_digest.
                    if c.valid_declared_operation() {
                        match self.command_argv(c) {
                            Ok((decl, argv))
                                if fintether_protocol::owner_read::ApprovalTarget::argv(&argv)
                                    == a.target =>
                            {
                                let deadline =
                                    std::cmp::min(now_ms().saturating_add(10000), a.expires_at);
                                if a.long_running {
                                    return self
                                        .start_long_running(
                                            c,
                                            d,
                                            identity,
                                            dir,
                                            a.expires_at,
                                            ticket,
                                            device,
                                            decl,
                                            argv,
                                        )
                                        .await;
                                }
                                let result = self
                                    .perform_declared(c, device, dir, deadline, decl, argv)
                                    .await?;
                                self.checkpoint("after_effect", c).await?;
                                ticket.finish(result.result.is_some())?;
                                self.save_approved(
                                    c,
                                    d,
                                    identity,
                                    dir,
                                    a.expires_at,
                                    result.clone(),
                                )?;
                                self.checkpoint("after_finish", c).await?;
                                let result = if self.cancelled() {
                                    self.cancelled_result(c, dir, true)?
                                } else {
                                    result
                                };
                                self.save_approved(
                                    c,
                                    d,
                                    identity,
                                    dir,
                                    a.expires_at,
                                    result.clone(),
                                )?;
                                return Ok(result);
                            }
                            _ => {
                                ticket.finish(false)?;
                                super::audit_event(
                                    dir,
                                    "approval_decision",
                                    serde_json::json!({"request_id":a.request_id,"call_id":c.call_id,"args_digest":c.args_digest,"result":"approval_stale"}),
                                )?;
                                let result = ReadResult {
                                    call_id: c.call_id.clone(),
                                    request_digest: c.digest()?,
                                    result: None,
                                    error_code: Some("approval_stale".into()),
                                    approval: None,
                                };
                                self.save_approved(
                                    c,
                                    d,
                                    identity,
                                    dir,
                                    a.expires_at,
                                    result.clone(),
                                )?;
                                return Ok(result);
                            }
                        }
                    }
                    let result = self
                        .perform(
                            c,
                            device,
                            dir,
                            std::cmp::min(now_ms().saturating_add(10000), a.expires_at),
                        )
                        .await?;
                    self.checkpoint("after_effect", c).await?;
                    ticket.finish(result.result.is_some())?;
                    // Durable data follows durable fence completion, before send/crash gate.
                    self.save_approved(c, d, identity, dir, a.expires_at, result.clone())?;
                    self.checkpoint("after_finish", c).await?;
                    let result = if self.cancelled() {
                        self.cancelled_result(c, dir, true)?
                    } else {
                        result
                    };
                    self.save_approved(c, d, identity, dir, a.expires_at, result.clone())?;
                    return Ok(result);
                }
            }
        }
        let mut decision =
            serde_json::json!({"call_id":c.call_id,"args_digest":c.args_digest,"result":code});
        if let Some(request_id) = decision_request_id {
            decision
                .as_object_mut()
                .unwrap()
                .insert("request_id".into(), serde_json::Value::String(request_id));
        }
        super::audit_event(dir, "approval_decision", decision)?;
        let result = ReadResult {
            call_id: c.call_id.clone(),
            request_digest: c.digest()?,
            result: None,
            error_code: Some(code.into()),
            approval: None,
        };
        // An expired, content-free denial is returned, never persisted or renewed.
        // Successful terminal data above still requires strictly fresh storage.
        if code != "timed_out" {
            if let Some(expires) = cache_until {
                self.save_approved(c, d, identity, dir, expires, result.clone())?;
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
#[path = "read_governance_tests.rs"]
mod governance_tests;
#[cfg(test)]
mod tests {
    use super::*;
    fn identity() -> super::super::execution_ledger::Identity {
        super::super::execution_ledger::Identity {
            owner: fintether_protocol::Principal {
                tenant_id: "self".into(),
                issuer: "https://owner.example".into(),
                subject: "fixture".into(),
            },
            origin: "https://gateway.example".into(),
            device_id: "device".into(),
            device_key: "11".repeat(32),
            gateway_key: "22".repeat(32),
            session: "33".repeat(32),
        }
    }
    fn call(index: u32, path: &str) -> ReadCall {
        let args = fintether_protocol::owner_read::ReadArguments {
            content: None,
            path: path.into(),
            ..Default::default()
        };
        ReadCall {
            call_id: format!("00000000-0000-0000-0000-{index:012x}"),
            client_id: "https://client.example/metadata".into(),
            grant_id: "fixture-grant".into(),
            device_id: "fixture-device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 10000,
        }
    }
    #[tokio::test]
    async fn actual_rooted_reader_oracle_replay_policy_mutation_and_symlink_refusals() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("oracle.txt"), b"OWNED_READER_ORACLE").unwrap();
        std::fs::write(dir.path().join("outside.txt"), b"FORBIDDEN_OUTSIDE_ORACLE").unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside.txt"), root.join("escape")).unwrap();
        let policy = dir.path().join("policy.json");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"allow"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, mut reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--policy-file".into(),
                policy.clone().into(),
            ],
            dir.path(),
        )
        .unwrap();
        let reader = reader.as_mut().unwrap();
        let c = call(1, "oracle.txt");
        let result = reader
            .execute(&c, "fixture-device", dir.path(), Some(&identity().owner))
            .await
            .unwrap();
        assert_eq!(result.result.unwrap()["content"], "OWNED_READER_ORACLE");
        assert_eq!(
            reader
                .execute(&c, "fixture-device", dir.path(), Some(&identity().owner))
                .await
                .unwrap()
                .error_code
                .as_deref(),
            Some("replayed_call")
        );
        for (i, path) in ["../outside.txt", "escape", "/etc/passwd"]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                reader
                    .execute(
                        &call(i as u32 + 2, path),
                        "fixture-device",
                        dir.path(),
                        Some(&identity().owner)
                    )
                    .await
                    .unwrap()
                    .error_code
                    .as_deref(),
                Some("read_refused")
            );
        }
        let mut mutate = call(9, "oracle.txt");
        mutate.tool = "fs_write".into();
        assert_eq!(
            reader
                .execute(
                    &mutate,
                    "fixture-device",
                    dir.path(),
                    Some(&identity().owner)
                )
                .await
                .unwrap()
                .error_code
                .as_deref(),
            Some("invalid_request")
        );
        assert_eq!(
            reader
                .execute(
                    &call(10, "oracle.txt"),
                    "foreign-device",
                    dir.path(),
                    Some(&identity().owner)
                )
                .await
                .unwrap()
                .error_code
                .as_deref(),
            Some("invalid_request")
        );
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"deny"}}"#).unwrap();
        assert_eq!(
            reader
                .execute(
                    &call(11, "oracle.txt"),
                    "fixture-device",
                    dir.path(),
                    Some(&identity().owner)
                )
                .await
                .unwrap()
                .error_code
                .as_deref(),
            Some("policy_denied")
        );
        std::fs::remove_file(&policy).unwrap();
        assert_eq!(
            reader
                .execute(
                    &call(12, "oracle.txt"),
                    "fixture-device",
                    dir.path(),
                    Some(&identity().owner)
                )
                .await
                .unwrap()
                .error_code
                .as_deref(),
            Some("policy_denied")
        );
        assert_eq!(
            std::fs::read(root.join("oracle.txt")).unwrap(),
            b"OWNED_READER_ORACLE"
        );
        assert_eq!(
            std::fs::read(dir.path().join("outside.txt")).unwrap(),
            b"FORBIDDEN_OUTSIDE_ORACLE"
        );
        let audit = dir.path().join("owner-wss-audit/events.jsonl");
        assert!(fintether_audit::verify_chain(&audit).unwrap().ok);
        let records = std::fs::read_to_string(&audit).unwrap();
        let events: Vec<serde_json::Value> = records
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            events.iter().filter(|e| e["kind"] == "tool_call").count(),
            1
        );
        assert!(
            !records.contains("OWNED_READER_ORACLE")
                && !records.contains("FORBIDDEN_OUTSIDE_ORACLE")
        );
    }

    #[tokio::test]
    async fn shared_directory_notice_names_roots_and_keeps_write_approval() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let read = dir.path().join("read");
        let write = dir.path().join("write");
        std::fs::create_dir(&read).unwrap();
        std::fs::create_dir(&write).unwrap();
        let policy = dir.path().join("policy.json");
        std::fs::write(
            &policy,
            br#"{"default":"deny","tiers":{"read":"allow","write":"allow"}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                read.clone().into(),
                "--write-root".into(),
                write.clone().into(),
                "--policy-file".into(),
                policy.into(),
            ],
            dir.path(),
        )
        .unwrap();
        let notice = reader.unwrap().shared_directory_notice();
        assert!(notice.contains(&format!("shared read directory {}", read.display())));
        assert!(notice.contains(&format!("shared write directory {}", write.display())));
        assert!(notice.contains("writes still need exact owner approval"));
    }
}

#[cfg(test)]
pub(super) fn test_builtin_selection() -> crate::owner_backend::OwnerBackendSelection {
    crate::owner_backend::OwnerBackendSelection {
        kind: crate::owner_backend::OwnerBackendKind::Builtin,
        finsafe_bin: None,
        finsafe_policy_dir: None,
        finsafe_cli_version: None,
        finsafe_bin_digest: None,
    }
}

#[cfg(test)]
pub(super) fn test_parse_reader(
    values: Vec<OsString>,
    dir: &std::path::Path,
) -> Result<(Vec<OsString>, Option<Reader>)> {
    Reader::parse(values, &test_builtin_selection(), dir)
}

#[allow(clippy::type_complexity)]
fn build_owner_provider(
    selection: &crate::owner_backend::OwnerBackendSelection,
    data_dir: &std::path::Path,
    read_root: PathBuf,
    write_root: Option<PathBuf>,
    policy_dir: PathBuf,
) -> Result<(
    crate::host_tools::HostToolProvider,
    Option<std::sync::Arc<dyn crate::finsafe::FinSafeInvoker>>,
    Option<String>,
)> {
    let sandbox = write_root.clone().unwrap_or_else(|| read_root.clone());
    if selection.kind == crate::owner_backend::OwnerBackendKind::Builtin {
        return Ok((
            crate::host_tools::HostToolProvider::new(read_root, sandbox)?,
            None,
            None,
        ));
    }
    let (invoker, version) = crate::owner_backend::open_finsafe_invoker(selection, data_dir)
        .map_err(|()| anyhow::anyhow!("{}", crate::owner_backend::REFUSAL))?;
    let roots = crate::finsafe::PolicyRoots::from_daemon_paths(
        read_root.clone(),
        sandbox.clone(),
        data_dir.to_path_buf(),
        policy_dir,
    );
    let mut host = crate::host_tools::HostToolProvider::new(read_root, sandbox)?;
    host.selected_backend = Some("finsafe".into());
    host.finsafe_fs = Some(std::sync::Arc::new(crate::finsafe::FinSafeFsContext {
        invoker: invoker.clone(),
        roots,
        selected_backend: "finsafe".into(),
    }));
    Ok((host, Some(invoker), Some(version)))
}

#[cfg(test)]
mod approval_tests {
    use super::*;
    fn identity() -> super::super::execution_ledger::Identity {
        super::super::execution_ledger::Identity {
            owner: fintether_protocol::Principal {
                tenant_id: "self".into(),
                issuer: "https://owner.example".into(),
                subject: "fixture".into(),
            },
            origin: "https://gateway.example".into(),
            device_id: "device".into(),
            device_key: "11".repeat(32),
            gateway_key: "22".repeat(32),
            session: "33".repeat(32),
        }
    }
    #[tokio::test]
    async fn prompt_creates_canonical_pause_without_read_or_future_authority() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.txt"), "oracle-must-not-be-returned").unwrap();
        let policy = d.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, mut reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.into_os_string(),
                "--policy-file".into(),
                policy.into_os_string(),
            ],
            d.path(),
        )
        .unwrap();
        let args = fintether_protocol::owner_read::ReadArguments {
            content: None,
            path: "a.txt".into(),
            ..Default::default()
        };
        let call = ReadCall {
            call_id: "00000000-0000-0000-0000-000000000001".into(),
            client_id: "https://client.example/metadata".into(),
            grant_id: "grant-fixture".into(),
            device_id: "device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 10000,
        };
        let reader = reader.as_mut().unwrap();
        let result = reader
            .execute(&call, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        assert!(
            result.result.is_none() && result.approval.is_some(),
            "prompt must pause, not return policy_denied or execute"
        );
        let a = result.approval.unwrap();
        assert!(a.binds(&call));
        let repeated = reader
            .execute(&call, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        assert_eq!(repeated.approval.unwrap(), a);
        assert!(
            !std::fs::read_to_string(d.path().join("owner-wss-audit/events.jsonl"))
                .unwrap()
                .contains("tool_call")
        );
    }
    #[tokio::test]
    async fn non_binding_decision_releases_pause_slot_ac15() {
        use fintether_protocol::owner_read::ApprovalDecision;
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.txt"), "NEVER_READ").unwrap();
        let policy = d.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, mut reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.into_os_string(),
                "--policy-file".into(),
                policy.into_os_string(),
            ],
            d.path(),
        )
        .unwrap();
        let r = reader.as_mut().unwrap();
        let args = fintether_protocol::owner_read::ReadArguments {
            content: None,
            path: "a.txt".into(),
            ..Default::default()
        };
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-000000000001".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture".into(),
            device_id: "device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 10000,
        };
        let identity = identity();
        let needs = r
            .execute(&c, "device", d.path(), Some(&identity.owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        assert!(r.paused.contains_key(&c.call_id));
        let mut bad = ApprovalDecision::from_needs(&needs, "approve", now_ms());
        bad.nonce = "altered".into();
        let out = r.decide(&c, &bad, &identity, d.path()).await.unwrap();
        assert_eq!(out.error_code.as_deref(), Some("approval_denied"));
        assert!(!r.paused.contains_key(&c.call_id));
    }
    #[tokio::test]
    async fn canonical_continuation_is_exact_single_use_current_policy_root_and_pause_bound() {
        use fintether_protocol::owner_read::ApprovalDecision;
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.txt"), "APPROVED_READ_ORACLE").unwrap();
        let policy = d.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, mut reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--policy-file".into(),
                policy.clone().into(),
            ],
            d.path(),
        )
        .unwrap();
        let r = reader.as_mut().unwrap();
        let args = fintether_protocol::owner_read::ReadArguments {
            content: None,
            path: "a.txt".into(),
            ..Default::default()
        };
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-000000000001".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture".into(),
            device_id: "device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 10000,
        };
        let identity = super::super::execution_ledger::Identity {
            owner: fintether_protocol::Principal {
                tenant_id: "self".into(),
                issuer: "https://owner.example".into(),
                subject: "fixture".into(),
            },
            origin: "https://gateway.example".into(),
            device_id: "device".into(),
            device_key: "11".repeat(32),
            gateway_key: "22".repeat(32),
            session: "33".repeat(32),
        };
        let a = r
            .execute(&c, "device", d.path(), Some(&identity.owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        let mut expired_call = c.clone();
        expired_call.call_id = "00000000-0000-0000-0000-0000000000ee".into();
        let mut expired_pause = a.clone();
        expired_pause.call_id = expired_call.call_id.clone();
        expired_pause.expires_at = now_ms() - 1;
        r.paused.insert(
            expired_call.call_id.clone(),
            (expired_call.clone(), expired_pause),
        );
        assert_eq!(
            r.reconnect_pauses(),
            vec![a.request_id.clone()],
            "only live ORIGINAL in-memory pause is advertised"
        );
        assert!(!r.paused.contains_key(&expired_call.call_id));
        // Another actual pause: cancellation must not touch the original pause,
        // file effects, terminal data or the durable execution fence.
        let mut cancelled_call = c.clone();
        cancelled_call.call_id = "00000000-0000-0000-0000-0000000000cc".into();
        let mut cancelled_need = a.clone();
        cancelled_need.call_id = cancelled_call.call_id.clone();
        cancelled_need.request_id = ulid::Ulid::new().to_string();
        r.paused.insert(
            cancelled_call.call_id.clone(),
            (cancelled_call.clone(), cancelled_need),
        );
        let cancellation =
            fintether_protocol::owner_read::CancelCall::for_call(&cancelled_call).unwrap();
        for field in [
            "call_id",
            "client_id",
            "grant_id",
            "device_id",
            "request_digest",
        ] {
            let mut v = serde_json::to_value(&cancellation).unwrap();
            v[field] = serde_json::json!("wrong");
            let bad = serde_json::from_value(v).unwrap();
            let result = r.cancel_paused(&bad, d.path());
            if field == "call_id" {
                assert!(!result.unwrap());
            } else {
                assert!(result.is_err());
            }
            assert!(r.paused.contains_key(&cancelled_call.call_id));
        }
        assert!(
            r.cancel_paused(&cancellation, &root.join("a.txt")).is_err(),
            "audit failure retains exact pause"
        );
        assert!(r.paused.contains_key(&cancelled_call.call_id));
        assert!(r.cancel_paused(&cancellation, d.path()).unwrap());
        assert!(
            !r.cancel_paused(&cancellation, d.path()).unwrap(),
            "duplicate control inert"
        );
        assert_eq!(r.reconnect_pauses(), vec![a.request_id.clone()]);
        assert!(!d.path().join("execution-ledger/history.jsonl").exists());
        assert_eq!(
            std::fs::read_to_string(root.join("a.txt")).unwrap(),
            "APPROVED_READ_ORACLE"
        );
        for (field, hostile_call_id) in [
            "request_id",
            "device_id",
            "call_id",
            "tool",
            "intent",
            "args_digest",
            "nonce",
            "expires_at",
            "decided_at",
            "decision",
        ]
        .into_iter()
        .zip(0x100u32..)
        {
            let mut ci = c.clone();
            ci.call_id = format!("00000000-0000-0000-0000-{hostile_call_id:012x}");
            let ai = r
                .execute(&ci, "device", d.path(), Some(&identity.owner))
                .await
                .unwrap()
                .approval
                .unwrap();
            let good_i = ApprovalDecision::from_needs(&ai, "approve", now_ms());
            let mut v = serde_json::to_value(&good_i).unwrap();
            v[field] = match field {
                "expires_at" | "decided_at" => serde_json::json!(0),
                "intent" => serde_json::json!("write"),
                _ => serde_json::json!("altered"),
            };
            let bad: ApprovalDecision = serde_json::from_value(v).unwrap();
            let out = r.decide(&ci, &bad, &identity, d.path()).await.unwrap();
            assert_eq!(
                out.error_code.as_deref(),
                Some("approval_denied"),
                "{field}"
            );
            assert!(out.result.is_none());
            assert!(
                !r.paused.contains_key(&ci.call_id),
                "{field} non-binding decision must release the pause slot"
            );
        }
        let mut foreign = c.clone();
        foreign.client_id = "https://other.example/doc".into();
        let foreign_good = ApprovalDecision::from_needs(&a, "approve", now_ms());
        assert!(r
            .decide(&foreign, &foreign_good, &identity, d.path())
            .await
            .unwrap()
            .result
            .is_none());
        let mut c_ok = c.clone();
        c_ok.call_id = "00000000-0000-0000-0000-0000000000aa".into();
        let a_ok = r
            .execute(&c_ok, "device", d.path(), Some(&identity.owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        let good_ok = ApprovalDecision::from_needs(&a_ok, "approve", now_ms());
        // Unrelated policy version drift must not reject an unchanged permitted target.
        std::fs::write(
            &policy,
            br#"{ "default":"deny", "tiers":{"read":"prompt","write":"deny"}}"#,
        )
        .unwrap();
        let out = r
            .decide(&c_ok, &good_ok, &identity, d.path())
            .await
            .unwrap();
        assert!(serde_json::to_string(&out.result)
            .unwrap()
            .contains("APPROVED_READ_ORACLE"));
        let cached = r
            .decide(&c_ok, &good_ok, &identity, d.path())
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(&cached).unwrap(),
            serde_json::to_value(&out).unwrap(),
            "exact fresh-frame redelivery returns terminal result without executing again"
        );
        // Cached content is still bound to the verified full owner/key/session, not a boolean.
        for field in 0..7 {
            let mut changed = identity.clone();
            match field {
                0 => changed.owner.tenant_id = "other-tenant".into(),
                1 => changed.owner.issuer = "https://other-issuer.example".into(),
                2 => changed.owner.subject = "other-owner".into(),
                3 => changed.origin = "https://other-gateway.example".into(),
                4 => changed.device_key = "44".repeat(32),
                5 => changed.gateway_key = "55".repeat(32),
                _ => changed.session = "66".repeat(32),
            }
            assert!(
                r.decide(&c_ok, &good_ok, &changed, d.path())
                    .await
                    .unwrap()
                    .result
                    .is_none(),
                "cached identity field {field}"
            );
        }
        let mut other = c_ok.clone();
        other.grant_id = "other-grant".into();
        assert!(r
            .decide(&other, &good_ok, &identity, d.path())
            .await
            .unwrap()
            .result
            .is_none());
        assert_eq!(
            serde_json::to_value(
                r.execute(&c_ok, "device", d.path(), Some(&identity.owner))
                    .await
                    .unwrap()
            )
            .unwrap(),
            serde_json::to_value(&out).unwrap(),
            "operation redelivery returns terminal, not needs_approval"
        );
        std::fs::write(&policy, br#"{"default":"deny"}"#).unwrap();
        assert!(
            r.decide(&c_ok, &good_ok, &identity, d.path())
                .await
                .unwrap()
                .result
                .is_none(),
            "current policy must not release cached read content"
        );
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"}}"#).unwrap();
        r.terminal.get_mut(&c_ok.call_id).unwrap().expires_at = now_ms() - 1;
        assert!(
            r.decide(&c_ok, &good_ok, &identity, d.path())
                .await
                .unwrap()
                .result
                .is_none(),
            "expired memo cannot release terminal content"
        );
        r.terminal.clear();
        let good_fence = ApprovalDecision::from_needs(&a_ok, "approve", now_ms());
        r.paused
            .insert(c_ok.call_id.clone(), (c_ok.clone(), a_ok.clone()));
        assert!(
            r.decide(&c_ok, &good_fence, &identity, d.path())
                .await
                .unwrap()
                .result
                .is_none(),
            "durable execution history must refuse even a restored copy of a consumed pause"
        );
        for (i, case) in ["deny", "expire", "policy", "root", "target", "lost"]
            .iter()
            .enumerate()
        {
            std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"}}"#).unwrap();
            let mut c = c.clone();
            c.call_id = format!("00000000-0000-0000-0000-{:012x}", i + 2);
            let mut a = r
                .execute(&c, "device", d.path(), Some(&identity.owner))
                .await
                .unwrap()
                .approval
                .unwrap();
            if *case == "expire" {
                a.expires_at = now_ms() - 1;
                r.paused.get_mut(&c.call_id).unwrap().1 = a.clone();
            }
            let decision = ApprovalDecision::from_needs(
                &a,
                if *case == "deny" { "deny" } else { "approve" },
                std::cmp::min(now_ms(), a.expires_at),
            );
            match *case {
                "policy" => {
                    std::fs::write(&policy, br#"{"default":"deny"}"#).unwrap();
                }
                "root" => {
                    std::fs::remove_file(root.join("a.txt")).unwrap();
                    std::os::unix::fs::symlink(d.path().join("outside"), root.join("a.txt"))
                        .unwrap();
                }
                "target" => {
                    r.paused.get_mut(&c.call_id).unwrap().1.target.value = "changed.txt".into();
                }
                "lost" => {
                    r.paused.clear();
                }
                _ => {}
            }
            let terminal_before =
                std::fs::read(d.path().join("terminal-results/results.json")).ok();
            let ledger_before = std::fs::read(d.path().join("execution-ledger/history.jsonl")).ok();
            let result = r.decide(&c, &decision, &identity, d.path()).await.unwrap();
            assert!(result.result.is_none(), "{case}");
            if *case == "expire" {
                assert_eq!(result.error_code.as_deref(), Some("timed_out"));
                assert!(!r.paused.contains_key(&c.call_id) && !r.terminal.contains_key(&c.call_id));
                assert!(
                    std::fs::read(d.path().join("terminal-results/results.json")).ok()
                        == terminal_before
                );
                assert!(
                    std::fs::read(d.path().join("execution-ledger/history.jsonl")).ok()
                        == ledger_before
                );
            }
            assert!(matches!(
                result.error_code.as_deref(),
                Some("approval_denied" | "approval_stale" | "timed_out")
            ));
            if *case == "root" {
                std::fs::remove_file(root.join("a.txt")).unwrap();
                std::fs::write(root.join("a.txt"), "APPROVED_READ_ORACLE").unwrap();
            }
        }
        let text = std::fs::read_to_string(d.path().join("owner-wss-audit/events.jsonl")).unwrap();
        let successes = text
            .lines()
            .filter(|l| {
                serde_json::from_str::<serde_json::Value>(l).unwrap()["kind"] == "tool_call"
            })
            .count();
        assert_eq!(successes, 1, "zero duplicate/hostile/fault reads");
        eprintln!("PASS canonical device continuation:10 field mutations,client binding,replay,6 denial/drift/lost-pause cases,unrelated policy drift; exactly1 successful real read");
    }
    #[tokio::test]
    async fn canonical_write_exact_content_context_and_durable_reopen_fence() {
        use fintether_protocol::owner_read::ApprovalDecision;
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let policy = dir.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"write":"allow"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let values = vec![
            "--read-root".into(),
            root.clone().into(),
            "--write-root".into(),
            root.clone().into(),
            "--policy-file".into(),
            policy.clone().into(),
        ];
        let (_, reader) = test_parse_reader(values.clone(), dir.path()).unwrap();
        let mut reader = reader.unwrap();
        let args = fintether_protocol::owner_read::ReadArguments {
            path: "approved.txt".into(),
            content: Some("REAL_TYPED_WRITE_ORACLE".into()),
            ..Default::default()
        };
        let mut c = ReadCall {
            call_id: "00000000-0000-0000-0000-000000000001".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "write-grant".into(),
            device_id: "device".into(),
            tool: "fs_write".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Write,
            expires_at: now_ms() + 10000,
        };
        let identity = super::super::execution_ledger::Identity {
            owner: fintether_protocol::Principal {
                tenant_id: "self".into(),
                issuer: "https://owner.example".into(),
                subject: "owner".into(),
            },
            origin: "https://gateway.example".into(),
            device_id: "device".into(),
            device_key: "11".repeat(32),
            gateway_key: "22".repeat(32),
            session: "33".repeat(32),
        };
        let a = reader
            .execute(&c, "device", dir.path(), Some(&identity.owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        assert!(!root.join("approved.txt").exists());
        for (field, hostile_call_id) in [
            "request_id",
            "device_id",
            "call_id",
            "tool",
            "intent",
            "args_digest",
            "nonce",
            "expires_at",
            "decided_at",
            "decision",
        ]
        .into_iter()
        .zip(0x100u32..)
        {
            let mut ci = c.clone();
            ci.call_id = format!("00000000-0000-0000-0000-{hostile_call_id:012x}");
            let ai = reader
                .execute(&ci, "device", dir.path(), Some(&identity.owner))
                .await
                .unwrap()
                .approval
                .unwrap();
            let good_i = ApprovalDecision::from_needs(&ai, "approve", now_ms());
            let mut v = serde_json::to_value(&good_i).unwrap();
            v[field] = match field {
                "expires_at" | "decided_at" => serde_json::json!(0),
                "intent" => serde_json::json!("read"),
                _ => serde_json::json!("altered"),
            };
            let bad: ApprovalDecision = serde_json::from_value(v).unwrap();
            let out = reader
                .decide(&ci, &bad, &identity, dir.path())
                .await
                .unwrap();
            assert_eq!(
                out.error_code.as_deref(),
                Some("approval_denied"),
                "{field}"
            );
            assert!(out.result.is_none());
            assert!(
                !reader.paused.contains_key(&ci.call_id),
                "{field} non-binding decision must release the pause slot"
            );
            assert!(!root.join("approved.txt").exists(), "{field}");
        }
        let mut changed = c.clone();
        changed.arguments.content = Some("SUBSTITUTED".into());
        changed.args_digest = ReadCall::args_digest(&changed.arguments).unwrap();
        let good_orig = ApprovalDecision::from_needs(&a, "approve", now_ms());
        assert!(reader
            .decide(&changed, &good_orig, &identity, dir.path())
            .await
            .unwrap()
            .result
            .is_none());
        assert!(!root.join("approved.txt").exists());
        let mut c_ok = c.clone();
        c_ok.call_id = "00000000-0000-0000-0000-0000000000aa".into();
        let a_ok = reader
            .execute(&c_ok, "device", dir.path(), Some(&identity.owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        let good_ok = ApprovalDecision::from_needs(&a_ok, "approve", now_ms());
        // Version changed without changed permission/target remains valid, per R7.
        std::fs::write(
            &policy,
            br#"{ "default":"deny", "tiers":{"read":"prompt","write":"allow"}}"#,
        )
        .unwrap();
        assert!(reader
            .decide(&c_ok, &good_ok, &identity, dir.path())
            .await
            .unwrap()
            .result
            .is_some());
        assert_eq!(
            std::fs::read_to_string(root.join("approved.txt")).unwrap(),
            "REAL_TYPED_WRITE_ORACLE"
        );
        std::fs::write(root.join("approved.txt"), "REPLAY_SENTINEL").unwrap();
        assert!(reader
            .decide(&c_ok, &good_ok, &identity, dir.path())
            .await
            .unwrap()
            .result
            .is_some());
        assert_eq!(
            std::fs::read_to_string(root.join("approved.txt")).unwrap(),
            "REPLAY_SENTINEL"
        );
        let (_, reader) = test_parse_reader(values.clone(), dir.path()).unwrap();
        let mut reopened = reader.unwrap();
        let ledger_before =
            std::fs::read(dir.path().join("execution-ledger/history.jsonl")).unwrap();
        // A new pinned session can recover DATA; it cannot revive the execution pause.
        let mut renewed = identity.clone();
        renewed.session = "44".repeat(32);
        let recovered = reopened
            .recover(&c_ok, &good_ok, &renewed, dir.path())
            .unwrap();
        assert!(recovered.result.is_some());
        for field in [
            "tenant",
            "issuer",
            "subject",
            "origin",
            "device",
            "device_key",
            "gateway_key",
        ] {
            let mut altered = renewed.clone();
            match field {
                "tenant" => altered.owner.tenant_id = "other".into(),
                "issuer" => altered.owner.issuer = "https://other.example".into(),
                "subject" => altered.owner.subject = "other".into(),
                "origin" => altered.origin = "https://other.example".into(),
                "device" => altered.device_id = "other".into(),
                "device_key" => altered.device_key = "55".repeat(32),
                "gateway_key" => altered.gateway_key = "66".repeat(32),
                _ => unreachable!(),
            }
            assert!(
                reopened
                    .recover(&c_ok, &good_ok, &altered, dir.path())
                    .map(|r| r.result.is_none())
                    .unwrap_or(true),
                "{field}"
            );
        }
        for field in ["client", "grant", "digest", "nonce"] {
            let mut call = c_ok.clone();
            let mut decision = good_ok.clone();
            match field {
                "client" => call.client_id = "https://other.example".into(),
                "grant" => call.grant_id = "other".into(),
                "digest" => call.args_digest = format!("sha256:{}", "7".repeat(64)),
                "nonce" => decision.nonce = "88".repeat(16),
                _ => unreachable!(),
            }
            assert!(
                reopened
                    .recover(&call, &decision, &renewed, dir.path())
                    .map(|r| r.result.is_none())
                    .unwrap_or(true),
                "{field}"
            );
        }
        std::fs::write(
            &policy,
            br#"{"default":"deny","tiers":{"read":"prompt","write":"deny"}}"#,
        )
        .unwrap();
        assert!(reopened
            .recover(&c_ok, &good_ok, &renewed, dir.path())
            .unwrap()
            .result
            .is_none());
        std::fs::write(
            &policy,
            br#"{"default":"deny","tiers":{"read":"prompt","write":"allow"}}"#,
        )
        .unwrap();
        let mut bad_ack = recovered.ack().unwrap();
        bad_ack.result_digest = "wrong".into();
        assert!(reopened.ack(&bad_ack, &renewed, dir.path()).is_err());
        assert!(reopened
            .recover(&c_ok, &good_ok, &renewed, dir.path())
            .unwrap()
            .result
            .is_some());
        reopened
            .ack(&recovered.ack().unwrap(), &renewed, dir.path())
            .unwrap();
        assert!(reopened
            .recover(&c_ok, &good_ok, &renewed, dir.path())
            .unwrap()
            .result
            .is_none());
        assert!(
            std::fs::read(dir.path().join("execution-ledger/history.jsonl")).unwrap()
                == ledger_before
        );
        assert_eq!(
            std::fs::read_to_string(root.join("approved.txt")).unwrap(),
            "REPLAY_SENTINEL"
        );
        reopened
            .paused
            .insert(c_ok.call_id.clone(), (c_ok.clone(), a_ok.clone()));
        assert_eq!(
            reopened
                .decide(&c_ok, &good_ok, &identity, dir.path())
                .await
                .unwrap()
                .error_code
                .as_deref(),
            Some("replayed_call")
        );
        assert_eq!(
            std::fs::read_to_string(root.join("approved.txt")).unwrap(),
            "REPLAY_SENTINEL"
        );
        c.call_id = "00000000-0000-0000-0000-000000000002".into();
        c.arguments.path = "uncertain.txt".into();
        c.args_digest = ReadCall::args_digest(&c.arguments).unwrap();
        let a = reopened
            .execute(&c, "device", dir.path(), Some(&identity.owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        let decision = ApprovalDecision::from_needs(&a, "approve", now_ms());
        let claim = super::super::execution_ledger::Claim::approved_file(
            &identity, &c, &decision, &a, &root, "policy", false,
        )
        .unwrap();
        drop(super::super::execution_ledger::begin(dir.path(), claim).unwrap());
        drop(reopened);
        let (_, reader) = test_parse_reader(values, dir.path()).unwrap();
        let mut reopened = reader.unwrap();
        reopened.paused.insert(c.call_id.clone(), (c.clone(), a));
        assert_eq!(
            reopened
                .decide(&c, &decision, &identity, dir.path())
                .await
                .unwrap()
                .error_code
                .as_deref(),
            Some("execution_uncertain")
        );
        assert!(!root.join("uncertain.txt").exists());
    }
}

/// Medium author-side Standard acceptance: AC-4, BD-AC-2.
/// Design: docs/design/2026-11-21_remote-approval-and-finshield-governance.md
/// §9.5 AC-4, §13.1 shared floor / BD-AC-2.
#[cfg(test)]
mod medium_acceptance_tests {
    use super::*;
    use fintether_protocol::owner_read::ApprovalDecision;
    /// AC-4: expiry is absolute. 50 approvals that were decided while valid but delivered after
    /// `expires_at` (fault-proxy delayed-delivery shape) → 0 executions, each `timed_out`.
    #[tokio::test]
    async fn ac4_delayed_approve_after_expires_at_never_executes() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.txt"), "AC4_EXPIRED_ORACLE").unwrap();
        let policy = d.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, mut reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--policy-file".into(),
                policy.into(),
            ],
            d.path(),
        )
        .unwrap();
        let r = reader.as_mut().unwrap();
        let identity = super::super::execution_ledger::Identity {
            owner: fintether_protocol::Principal {
                tenant_id: "self".into(),
                issuer: "https://owner.example".into(),
                subject: "fixture".into(),
            },
            origin: "https://gateway.example".into(),
            device_id: "device".into(),
            device_key: "11".repeat(32),
            gateway_key: "22".repeat(32),
            session: "33".repeat(32),
        };
        for i in 0..50u32 {
            let args = fintether_protocol::owner_read::ReadArguments {
                content: None,
                path: "a.txt".into(),
                ..Default::default()
            };
            let c = ReadCall {
                call_id: format!("00000000-0000-0000-0000-{:012x}", 0xac40 + i),
                client_id: "https://client.example/doc".into(),
                grant_id: "fixture".into(),
                device_id: "device".into(),
                tool: "fs_read".into(),
                args_digest: ReadCall::args_digest(&args).unwrap(),
                arguments: args,
                intent: ToolIntent::Read,
                expires_at: now_ms() + 10000,
            };
            let mut a = r
                .execute(&c, "device", d.path(), Some(&identity.owner))
                .await
                .unwrap()
                .approval
                .unwrap();
            // The owner approved in time; delivery lands 1..50 ms after expiry.
            a.expires_at = now_ms() - 1 - i64::from(i);
            r.paused.get_mut(&c.call_id).unwrap().1 = a.clone();
            let decision = ApprovalDecision::from_needs(&a, "approve", a.expires_at);
            let out = r.decide(&c, &decision, &identity, d.path()).await.unwrap();
            assert!(
                out.result.is_none(),
                "AC-4: expired approval executed (run {i})"
            );
            assert_eq!(out.error_code.as_deref(), Some("timed_out"), "run {i}");
            // Redelivery of the same late decision is still inert.
            let again = r.decide(&c, &decision, &identity, d.path()).await.unwrap();
            assert!(
                again.result.is_none(),
                "AC-4: replayed late approval executed (run {i})"
            );
        }
        let audit = d.path().join("owner-wss-audit/events.jsonl");
        assert!(fintether_audit::verify_chain(&audit).unwrap().ok);
        let text = std::fs::read_to_string(&audit).unwrap();
        assert!(
            !text.contains("tool_call"),
            "AC-4: device tool_call audit after expiry"
        );
        assert!(!text.contains("AC4_EXPIRED_ORACLE"));
        assert!(!d.path().join("execution-ledger/history.jsonl").exists());
    }

    /// BD-AC-2: one daemon artifact, no config downgrade. Flags that would disable §13.1 floor
    /// checks (digest, nonce/replay, expiry, caps, owner pin, approval) are refused by the
    /// connect argument parser in every build, and the test-hooks control is refused without
    /// the feature.
    #[test]
    fn bd_ac2_floor_downgrade_flags_are_rejected() {
        for flag in [
            "--skip-args-digest",
            "--no-replay-check",
            "--ignore-expiry",
            "--disable-approval",
            "--no-pending-caps",
            "--allow-owner-mismatch",
            "--edition=enterprise",
            "--trust-gateway-unsigned",
        ] {
            let parsed = test_parse_reader(vec![flag.into()], std::env::temp_dir().as_path())
                .and_then(|(rest, _)| super::super::super::args(rest).map(|_| ()));
            assert!(parsed.is_err(), "BD-AC-2: downgrade flag {flag} accepted");
        }
        #[cfg(not(feature = "test-hooks"))]
        assert!(test_parse_reader(
            vec!["--test-execution-control-fd".into(), "3".into()],
            std::env::temp_dir().as_path()
        )
        .is_err());
    }
}

/// Author-side medium cases: A-9, A-11, A-15 (declared-tool / policy drift).
/// Design §9.4 lines 1081, 1083, 1087.
#[cfg(test)]
mod arc_medium_tests {
    use super::*;
    use fintether_protocol::owner_read::ApprovalDecision;
    use std::os::unix::fs::PermissionsExt;

    fn identity() -> super::super::execution_ledger::Identity {
        super::super::execution_ledger::Identity {
            owner: fintether_protocol::Principal {
                tenant_id: "self".into(),
                issuer: "https://owner.example".into(),
                subject: "fixture".into(),
            },
            origin: "https://gateway.example".into(),
            device_id: "device".into(),
            device_key: "11".repeat(32),
            gateway_key: "22".repeat(32),
            session: "33".repeat(32),
        }
    }

    fn prompt_reader(
        dir: &tempfile::TempDir,
        policy_text: &[u8],
    ) -> (std::path::PathBuf, std::path::PathBuf, Reader) {
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.txt"), "A11_ORACLE").unwrap();
        let policy = dir.path().join("policy");
        std::fs::write(&policy, policy_text).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--policy-file".into(),
                policy.clone().into(),
            ],
            dir.path(),
        )
        .unwrap();
        (root, policy, reader.unwrap())
    }

    fn read_call() -> ReadCall {
        let args = fintether_protocol::owner_read::ReadArguments {
            content: None,
            path: "a.txt".into(),
            ..Default::default()
        };
        ReadCall {
            call_id: "00000000-0000-0000-0000-00000000a011".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture".into(),
            device_id: "device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 10000,
        }
    }

    /// A-11: pause, reload policy.json with an unrelated change, approve → executes (no false stale).
    #[tokio::test]
    async fn a11_unrelated_policy_json_reload_does_not_false_stale() {
        let d = tempfile::tempdir().unwrap();
        let policy_text = br#"{"default":"deny","tiers":{"read":"prompt"}}"#;
        let (root, policy, mut r) = prompt_reader(&d, policy_text);
        let c = read_call();
        let a = r
            .execute(&c, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        // Unrelated: whitespace only. Intent permits are unchanged; hash changes.
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"} }"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let decision = ApprovalDecision::from_needs(&a, "approve", now_ms());
        let out = r
            .decide(&c, &decision, &identity(), d.path())
            .await
            .unwrap();
        assert_eq!(
            out.error_code.as_deref(),
            None,
            "unrelated policy.json change must not false-stale, got {:?}",
            out.error_code
        );
        assert_eq!(
            out.error_code, None,
            "unrelated policy.json change must not stale: {out:?}"
        );
        assert!(
            serde_json::to_string(&out.result)
                .unwrap()
                .contains("A11_ORACLE"),
            "approved read must still execute after unrelated policy reload: {out:?}"
        );
        let _ = root;
    }

    fn write_tools(dir: &tempfile::TempDir, body: &str) -> std::path::PathBuf {
        let path = dir.path().join("tools.toml");
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    /// `true` lives at `/usr/bin/true` on macOS and `/bin/true` on many Linux images.
    fn resolve_true_executable() -> PathBuf {
        if let Ok(out) = std::process::Command::new("sh")
            .arg("-c")
            .arg("command -v true 2>/dev/null || type -p true 2>/dev/null")
            .output()
        {
            if out.status.success() {
                let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !path.is_empty() && std::path::Path::new(&path).is_file() {
                    return PathBuf::from(path);
                }
            }
        }
        for candidate in ["/usr/bin/true", "/bin/true"] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return p;
            }
        }
        PathBuf::from("true")
    }

    fn command_reader(
        dir: &tempfile::TempDir,
        policy_text: &[u8],
        tools_body: &str,
    ) -> (std::path::PathBuf, Reader) {
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let policy = dir.path().join("policy");
        std::fs::write(&policy, policy_text).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tools = write_tools(dir, tools_body);
        let (_, reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--policy-file".into(),
                policy.into(),
                "--tools-file".into(),
                tools.into(),
            ],
            dir.path(),
        )
        .unwrap();
        (root, reader.unwrap())
    }

    fn command_call(
        tool: &str,
        intent: ToolIntent,
        fields: serde_json::Value,
        suffix: &str,
    ) -> ReadCall {
        let args = fintether_protocol::owner_read::ReadArguments::command(
            fields.as_object().cloned().unwrap(),
        );
        ReadCall {
            call_id: format!("00000000-0000-0000-0000-{suffix}"),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture".into(),
            device_id: "device".into(),
            tool: tool.into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent,
            expires_at: now_ms() + 10000,
        }
    }

    fn echo_tools(version: &str) -> String {
        format!(
            r#"[[tools]]
name = "echo_write"
description = "Echo argv"
kind = "command"
intent = "write"
command = "/bin/echo"
args_template = ["{version}", "{{{{payload}}}}"]
input_schema = {{ type = "object", properties = {{ payload = {{ type = "string" }} }}, required = ["payload"] }}
timeout_secs = 10
max_output_bytes = 65536
"#
        )
    }

    #[tokio::test]
    async fn explicit_tools_file_takes_precedence_over_data_directory_default() {
        let d = tempfile::tempdir().unwrap();
        let tools = r#"[[tools]]
name = "configured_echo"
description = "Configured command"
kind = "command"
intent = "read"
command = "/bin/echo"
args_template = ["EXPLICIT_TOOLS_FILE"]
"#;
        let (_, mut reader) =
            command_reader(&d, br#"{"default":"deny","tiers":{"read":"allow"}}"#, tools);
        let default = d.path().join("default-tools.toml");
        std::fs::write(
            &default,
            tools.replace("EXPLICIT_TOOLS_FILE", "DEFAULT_TOOLS_FILE"),
        )
        .unwrap();
        std::fs::set_permissions(&default, std::fs::Permissions::from_mode(0o600)).unwrap();
        // connect() attaches the data-directory default after parsing --tools-file.
        reader.attach_tools(default);
        let call = command_call(
            "configured_echo",
            ToolIntent::Read,
            serde_json::json!({}),
            "00000000f001",
        );
        let result = reader
            .execute(&call, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        assert_eq!(result.error_code, None);
        assert_eq!(
            result.result.unwrap()["stdout"],
            "EXPLICIT_TOOLS_FILE\n",
            "the explicit tool definition must determine which command executes"
        );
    }

    /// A successful declared-tool reply omits the executed command line.
    #[tokio::test]
    async fn declared_tool_success_reply_omits_command_line() {
        let d = tempfile::tempdir().unwrap();
        let token = "--token=abc-credential-value";
        let true_cmd = resolve_true_executable();
        let true_cmd_str = true_cmd.to_string_lossy();
        let spawn_ok = std::process::Command::new(&true_cmd)
            .arg(token)
            .status()
            .expect("spawn fixture true");
        assert!(
            spawn_ok.success(),
            "fixture executable {true_cmd_str} must accept arbitrary args on this host"
        );
        let tools = format!(
            r#"[[tools]]
name = "quiet"
description = "Succeeds without printing arguments"
kind = "command"
intent = "read"
command = "{true_cmd_str}"
args_template = ["{{{{flag}}}}"]
input_schema = {{ type = "object", properties = {{ flag = {{ type = "string" }} }}, required = ["flag"] }}
timeout_secs = 10
max_output_bytes = 65536
"#
        );
        let (_, mut reader) = command_reader(
            &d,
            br#"{"default":"deny","tiers":{"read":"allow"}}"#,
            &tools,
        );
        let call = command_call(
            "quiet",
            ToolIntent::Read,
            serde_json::json!({"flag": token}),
            "00000000f0c1",
        );
        let result = reader
            .execute(&call, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        assert_eq!(
            result.error_code, None,
            "declared quiet tool should succeed when {true_cmd_str} spawns; result={result:?}"
        );
        let rendered = serde_json::to_string(&result).unwrap();
        assert!(
            !rendered.contains(token),
            "declared-tool reply must omit the argument: {rendered}"
        );
        assert!(
            !rendered.contains("resolved_command"),
            "declared-tool reply must omit resolved_command: {rendered}"
        );
        assert!(
            !rendered.contains("__fintether_exec"),
            "declared-tool reply must omit execution metadata: {rendered}"
        );
        assert!(
            !rendered.contains(true_cmd_str.as_ref()),
            "declared-tool reply must omit the command path: {rendered}"
        );
        let body = result.result.expect("success body");
        assert_eq!(body["stdout"], "");
        assert_eq!(body["stderr"], "");
    }

    /// A-9: pause, change tools.toml so the resolved argv changes, then approve
    /// → `approval_stale` and no execution.
    #[tokio::test]
    async fn a9_declared_tool_argv_change_is_approval_stale_and_does_not_execute() {
        let d = tempfile::tempdir().unwrap();
        let (_root, mut r) = command_reader(
            &d,
            br#"{"default":"deny","tiers":{"write":"prompt"}}"#,
            &echo_tools("A9_V1"),
        );
        let c = command_call(
            "echo_write",
            ToolIntent::Write,
            serde_json::json!({"payload":"keep"}),
            "00000000a009",
        );
        let out = r
            .execute(&c, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        let a = out
            .approval
            .expect("declared command with prompt policy must pause");
        assert_eq!(a.target.kind, "argv");
        assert_eq!(
            a.target.value,
            serde_json::to_string(&["/bin/echo", "A9_V1", "keep"]).unwrap()
        );
        write_tools(&d, &echo_tools("A9_V2"));
        let decision = ApprovalDecision::from_needs(&a, "approve", now_ms());
        let out = r
            .decide(&c, &decision, &identity(), d.path())
            .await
            .unwrap();
        assert_eq!(out.error_code.as_deref(), Some("approval_stale"));
        assert!(
            out.result.is_none(),
            "stale approval must not execute: {out:?}"
        );
    }

    /// A-15: long-running declared tool is pausable; after approve the device
    /// replies `accepted`, then the terminal result is recoverable.
    #[tokio::test]
    async fn a15_long_running_declared_tool_pauses_then_accepts_then_completes() {
        let d = tempfile::tempdir().unwrap();
        let tools = r#"[[tools]]
name = "local-bot"
description = "Long-running agent stub"
kind = "command"
intent = "write"
long_running = true
command = "/bin/echo"
args_template = ["BOT", "{{goal}}"]
input_schema = { type = "object", properties = { goal = { type = "string" } }, required = ["goal"] }
timeout_secs = 10
max_output_bytes = 65536
"#;
        let (_root, mut r) = command_reader(
            &d,
            br#"{"default":"deny","tiers":{"write":"prompt"}}"#,
            tools,
        );
        let c = command_call(
            "local-bot",
            ToolIntent::Write,
            serde_json::json!({"goal":"ok"}),
            "00000000a015",
        );
        let out = r
            .execute(&c, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        let a = out
            .approval
            .expect("long-running declared tool must be pausable");
        assert!(a.long_running);
        assert_eq!(a.target.kind, "argv");
        assert_eq!(
            a.target.value,
            serde_json::to_string(&["/bin/echo", "BOT", "ok"]).unwrap()
        );
        let decision = ApprovalDecision::from_needs(&a, "approve", now_ms());
        let out = r
            .decide(&c, &decision, &identity(), d.path())
            .await
            .unwrap();
        assert_eq!(out.error_code, None);
        assert_eq!(
            out.result
                .as_ref()
                .and_then(|v| v.get("status"))
                .and_then(|v| v.as_str()),
            Some("accepted"),
            "approved long-running call must return accepted first: {out:?}"
        );
        let mut terminal = None;
        for _ in 0..50 {
            let got = r.recover(&c, &decision, &identity(), d.path()).unwrap();
            if got
                .result
                .as_ref()
                .and_then(|v| v.get("status"))
                .and_then(|v| v.as_str())
                != Some("accepted")
            {
                terminal = Some(got);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let terminal = terminal.expect("long-running tool must complete via recover");
        assert_eq!(terminal.error_code, None);
        let stdout = terminal
            .result
            .as_ref()
            .and_then(|v| v.get("stdout"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            stdout.contains("BOT") && stdout.contains("ok"),
            "terminal must be the executed argv output: {terminal:?}"
        );
        let rendered = serde_json::to_string(&terminal).unwrap();
        assert!(
            !rendered.contains("__fintether_exec") && !rendered.contains("resolved_command"),
            "long-running terminal reply must omit the command line: {rendered}"
        );
        assert!(
            !rendered.contains("/bin/echo"),
            "long-running terminal reply must omit the command: {rendered}"
        );
    }

    /// After an approval is issued, a tools.toml change that mutates argv
    /// cannot execute.
    #[tokio::test]
    async fn argv_mutation_after_approval_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (_root, mut r) = command_reader(
            &d,
            br#"{"default":"deny","tiers":{"write":"prompt"}}"#,
            &echo_tools("PRE"),
        );
        let c = command_call(
            "echo_write",
            ToolIntent::Write,
            serde_json::json!({"payload":"keep"}),
            "00000000a091",
        );
        let a = r
            .execute(&c, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        let decision = ApprovalDecision::from_needs(&a, "approve", now_ms());
        write_tools(&d, &echo_tools("POST"));
        let out = r
            .decide(&c, &decision, &identity(), d.path())
            .await
            .unwrap();
        assert_eq!(out.error_code.as_deref(), Some("approval_stale"));
        assert!(out.result.is_none());
    }

    /// A consumed approval decision cannot execute a second time.
    #[tokio::test]
    async fn replayed_decision_is_refused_and_does_not_reexecute() {
        let d = tempfile::tempdir().unwrap();
        let stamp = d.path().join("stamp");
        let tools = format!(
            r#"[[tools]]
name = "stamp_write"
description = "Append a stamp"
kind = "command"
intent = "write"
command = "/bin/sh"
args_template = ["-c", "echo ran >> {}"]
input_schema = {{ type = "object", properties = {{}} }}
timeout_secs = 10
max_output_bytes = 65536
"#,
            stamp.display()
        );
        let (_root, mut r) = command_reader(
            &d,
            br#"{"default":"deny","tiers":{"write":"prompt"}}"#,
            &tools,
        );
        let c = command_call(
            "stamp_write",
            ToolIntent::Write,
            serde_json::json!({}),
            "00000000a092",
        );
        let a = r
            .execute(&c, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        let decision = ApprovalDecision::from_needs(&a, "approve", now_ms());
        let first = r
            .decide(&c, &decision, &identity(), d.path())
            .await
            .unwrap();
        assert_eq!(
            first.error_code, None,
            "first approve must execute: {first:?}"
        );
        assert!(first.result.is_some());
        let first_text = std::fs::read_to_string(&stamp).unwrap();
        assert_eq!(first_text.matches("ran").count(), 1);
        let second = r
            .decide(&c, &decision, &identity(), d.path())
            .await
            .unwrap();
        // Cached terminal or deny, but never a second effect.
        assert!(
            second.error_code.as_deref() != Some("approval_stale") || second.result.is_none(),
            "replay must not start a new execution: {second:?}"
        );
        let second_text = std::fs::read_to_string(&stamp).unwrap();
        assert_eq!(
            second_text.matches("ran").count(),
            1,
            "replayed decision must not re-execute"
        );
    }

    /// AC-13: a v1 device accepts an approval_decision that carries reserved
    /// hardened fields and still authorizes only from the v1 binding fields.
    #[tokio::test]
    async fn ac13_v1_decide_ignores_reserved_hardened_fields() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("oracle.txt"), "ORACLE").unwrap();
        let policy = d.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, r) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--policy-file".into(),
                policy.into(),
            ],
            d.path(),
        )
        .unwrap();
        let mut r = r.unwrap();
        let args = fintether_protocol::owner_read::ReadArguments {
            path: "oracle.txt".into(),
            ..Default::default()
        };
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-00000000ac13".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture-grant".into(),
            device_id: "device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 10_000,
        };
        let out = r
            .execute(&c, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap();
        let a = out.approval.expect("prompted read");
        let mut decision = ApprovalDecision::from_needs(&a, "approve", now_ms());
        decision.grant_signature = Some("ab".repeat(32));
        decision.signer_id = Some("hardened-signer-v2".into());
        let out = r
            .decide(&c, &decision, &identity(), d.path())
            .await
            .unwrap();
        assert_eq!(out.error_code, None, "{out:?}");
        assert_eq!(
            out.result
                .as_ref()
                .and_then(|v| v.get("content"))
                .and_then(|v| v.as_str()),
            Some("ORACLE"),
            "v1 decide must ignore reserved fields and still execute: {out:?}"
        );
    }

    #[tokio::test]
    async fn enrolled_owner_grant_key_refuses_an_unsigned_approval() {
        use ed25519_dalek::Signer;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("oracle.txt"), "ORACLE").unwrap();
        let policy = d.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"prompt"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let public_key = hex::encode(signing.verifying_key().as_bytes());
        super::super::owner_grant_signer::install(d.path(), "owner-key", &public_key).unwrap();
        let (_, r) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--policy-file".into(),
                policy.into(),
            ],
            d.path(),
        )
        .unwrap();
        let mut r = r.unwrap();
        let args = fintether_protocol::owner_read::ReadArguments {
            path: "oracle.txt".into(),
            ..Default::default()
        };
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-00000000a111".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture-grant".into(),
            device_id: "device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 10_000,
        };
        let a = r
            .execute(&c, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        let unsigned = ApprovalDecision::from_needs(&a, "approve", now_ms());
        let denied = r
            .decide(&c, &unsigned, &identity(), d.path())
            .await
            .unwrap();
        assert_eq!(denied.error_code.as_deref(), Some("approval_denied"));
        assert!(denied.result.is_none());
        let mut signed = unsigned.clone();
        let bytes = fintether_protocol::owner_read::owner_grant_signature_bytes(
            &signed.request_id,
            &signed.args_digest,
            &signed.device_id,
            signed.expires_at,
            &signed.nonce,
        )
        .unwrap();
        signed.grant_signature = Some(hex::encode(signing.sign(&bytes).to_bytes()));
        signed.signer_id = Some("owner-key".into());
        let executed = r.decide(&c, &signed, &identity(), d.path()).await.unwrap();
        assert_eq!(executed.error_code, None, "{executed:?}");
        assert_eq!(
            executed
                .result
                .as_ref()
                .and_then(|v| v.get("content"))
                .and_then(|v| v.as_str()),
            Some("ORACLE")
        );
        let other = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);
        let c2 = ReadCall {
            call_id: "00000000-0000-0000-0000-00000000a112".into(),
            ..c.clone()
        };
        let prompted = r
            .execute(&c2, "device", d.path(), Some(&identity().owner))
            .await
            .unwrap()
            .approval
            .unwrap();
        let mut wrong = ApprovalDecision::from_needs(&prompted, "approve", now_ms());
        let wrong_bytes = fintether_protocol::owner_read::owner_grant_signature_bytes(
            &wrong.request_id,
            &wrong.args_digest,
            &wrong.device_id,
            wrong.expires_at,
            &wrong.nonce,
        )
        .unwrap();
        wrong.grant_signature = Some(hex::encode(other.sign(&wrong_bytes).to_bytes()));
        wrong.signer_id = Some("owner-key".into());
        let refused = r.decide(&c2, &wrong, &identity(), d.path()).await.unwrap();
        assert_eq!(refused.error_code.as_deref(), Some("approval_denied"));
        assert!(refused.result.is_none());
    }

    /// A-12 daemon floor: the 17th concurrent pause on this Reader is approval_limit.
    /// Distinct from the gateway store caps tested in standard_medium.rs.
    #[tokio::test]
    async fn a12_seventeenth_paused_call_on_the_daemon_is_approval_limit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let policy = dir.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"write":"allow"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, mut reader) = test_parse_reader(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--write-root".into(),
                root.clone().into(),
                "--policy-file".into(),
                policy.clone().into(),
            ],
            dir.path(),
        )
        .unwrap();
        let reader = reader.as_mut().unwrap();
        let principal = identity().owner;
        let write = |index: u32| {
            let args = fintether_protocol::owner_read::ReadArguments {
                path: format!("pause-{index}.txt"),
                content: Some("MUST_NOT_EXECUTE".into()),
                ..Default::default()
            };
            ReadCall {
                call_id: format!("00000000-0000-0000-0000-{index:012x}"),
                client_id: "https://client.example/metadata".into(),
                grant_id: "fixture-grant".into(),
                device_id: "fixture-device".into(),
                tool: "fs_write".into(),
                args_digest: ReadCall::args_digest(&args).unwrap(),
                arguments: args,
                intent: ToolIntent::Write,
                expires_at: now_ms() + 10000,
            }
        };
        let mut first = None;
        for i in 1..=16 {
            let c = write(i);
            let out = reader
                .execute(&c, "fixture-device", dir.path(), Some(&principal))
                .await
                .unwrap();
            assert!(
                out.approval.is_some() && out.error_code.is_none() && out.result.is_none(),
                "pause {i} must be needs_approval: {out:?}"
            );
            assert!(
                !root.join(format!("pause-{i}.txt")).exists(),
                "pause {i} must not execute"
            );
            if i == 1 {
                first = Some(c);
            }
        }
        assert_eq!(reader.paused.len(), 16);
        let over = write(17);
        let out = reader
            .execute(&over, "fixture-device", dir.path(), Some(&principal))
            .await
            .unwrap();
        assert_eq!(
            out.error_code.as_deref(),
            Some("approval_limit"),
            "17th concurrent pause must be approval_limit: {out:?}"
        );
        assert!(out.approval.is_none() && out.result.is_none());
        assert!(!root.join("pause-17.txt").exists());
        assert_eq!(
            reader.paused.len(),
            16,
            "the 17th call must not be admitted"
        );
        let first = first.expect("first pause");
        let out = reader
            .execute(&first, "fixture-device", dir.path(), Some(&principal))
            .await
            .unwrap();
        assert!(
            out.approval.is_some() && out.error_code.is_none(),
            "an existing paused identity must still redeliver, not hit the cap: {out:?}"
        );
        assert!(!root.join("pause-1.txt").exists());
    }
}

#[cfg(test)]
mod owner_finsafe_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn finsafe_fake() -> PathBuf {
        if let Ok(p) = std::env::var("CARGO_BIN_EXE_finsafe_fake") {
            let path = PathBuf::from(&p);
            assert!(
                path.is_file(),
                "CARGO_BIN_EXE_finsafe_fake points to missing file: {}",
                path.display()
            );
            return path;
        }
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| manifest.parent().expect("workspace").join("target"));
        let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
        let direct = target.join(&profile).join("finsafe_fake");
        if direct.is_file() {
            return direct;
        }
        panic!("finsafe_fake not built; run cargo build -p fintether-testkit --bin finsafe_fake");
    }

    fn finsafe_selection(bin: PathBuf) -> crate::owner_backend::OwnerBackendSelection {
        let policy_dir = tempfile::tempdir().expect("policy dir");
        std::fs::set_permissions(policy_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("policy dir mode");
        crate::owner_backend::OwnerBackendSelection {
            kind: crate::owner_backend::OwnerBackendKind::Finsafe,
            finsafe_bin: Some(bin),
            #[allow(deprecated)]
            finsafe_policy_dir: Some(policy_dir.into_path()),
            finsafe_cli_version: None,
            finsafe_bin_digest: None,
        }
    }

    #[tokio::test]
    async fn owner_finsafe_read_strips_exec_metadata_and_records_backend() {
        let bin = finsafe_fake();
        assert!(bin.is_file(), "build finsafe_fake: {:?}", bin);
        let selection = crate::owner_backend::preflight(&finsafe_selection(bin.clone()))
            .expect("finsafe preflight");
        let data_dir = tempfile::tempdir().unwrap();
        let read_dir = tempfile::tempdir().unwrap();
        let write_dir = tempfile::tempdir().unwrap();
        let root = read_dir.path().to_path_buf();
        std::fs::write(root.join("probe.txt"), b"FINSAFE_OWNER_READ").unwrap();
        let policy = data_dir.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"allow"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, reader) = Reader::parse(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--write-root".into(),
                write_dir.path().into(),
                "--policy-file".into(),
                policy.clone().into(),
            ],
            &selection,
            data_dir.path(),
        )
        .unwrap();
        let mut r = reader.unwrap();
        let args = fintether_protocol::owner_read::ReadArguments {
            path: "probe.txt".into(),
            ..Default::default()
        };
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-00000000f501".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture".into(),
            device_id: "device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 5000,
        };
        let out = r
            .execute(&c, "device", data_dir.path(), None)
            .await
            .unwrap();
        assert_eq!(out.error_code, None, "finsafe owner read failed: {:?}", out);
        let body = out.result.expect("read ok");
        assert_eq!(body["content"], "FINSAFE_OWNER_READ");
        assert!(body.get("__fintether_exec").is_none());
        let (_, ver) = r.policy_state().unwrap();
        assert!(ver.contains("backend=finsafe-"));
        assert!(ver.len() <= 256);
    }

    #[tokio::test]
    async fn owner_real_finsafe_read_when_required() {
        if std::env::var("FINTETHER_REQUIRE_REAL_FINSAFE")
            .ok()
            .as_deref()
            != Some("1")
        {
            return;
        }
        let bin = std::env::var_os("FINSAFE_BIN")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .expect("FINSAFE_BIN for real finsafe test");
        let selection = crate::owner_backend::preflight(&finsafe_selection(bin))
            .expect("real finsafe preflight");
        let data_dir = tempfile::tempdir().unwrap();
        let read_dir = tempfile::tempdir().unwrap();
        let write_dir = tempfile::tempdir().unwrap();
        let root = read_dir.path().to_path_buf();
        std::fs::write(root.join("real-probe.txt"), b"REAL_FINSAFE_OWNER_READ").unwrap();
        let policy = data_dir.path().join("policy");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"allow"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, reader) = Reader::parse(
            vec![
                "--read-root".into(),
                root.clone().into(),
                "--write-root".into(),
                write_dir.path().into(),
                "--policy-file".into(),
                policy.into(),
            ],
            &selection,
            data_dir.path(),
        )
        .unwrap();
        let mut r = reader.unwrap();
        let args = fintether_protocol::owner_read::ReadArguments {
            path: "real-probe.txt".into(),
            ..Default::default()
        };
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-00000000f502".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture".into(),
            device_id: "device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: now_ms() + 5000,
        };
        let out = r
            .execute(&c, "device", data_dir.path(), None)
            .await
            .unwrap();
        assert_eq!(out.error_code, None, "{:?}", out);
        assert_eq!(out.result.unwrap()["content"], "REAL_FINSAFE_OWNER_READ");
    }

    #[test]
    fn connect_refuses_data_dir_inside_read_root_builtin_and_finsafe() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let read = d.path().join("read");
        std::fs::create_dir_all(&read).unwrap();
        let policy = d.path().join("policy.json");
        std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"allow"}}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let args = vec![
            "--read-root".into(),
            read.as_os_str().to_owned(),
            "--policy-file".into(),
            policy.as_os_str().to_owned(),
        ];
        for selection in [test_builtin_selection(), test_finsafe_selection()] {
            let err = match Reader::parse(args.clone(), &selection, &read) {
                Err(e) => e,
                Ok(_) => panic!("expected connect layout refusal"),
            };
            assert!(
                err.to_string().contains("data directory"),
                "unexpected: {err:#}"
            );
        }
    }

    fn test_finsafe_selection() -> crate::owner_backend::OwnerBackendSelection {
        let bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("target/debug/finsafe_fake");
        crate::owner_backend::OwnerBackendSelection {
            kind: crate::owner_backend::OwnerBackendKind::Finsafe,
            finsafe_bin: bin.is_file().then_some(bin),
            finsafe_policy_dir: None,
            finsafe_cli_version: Some("0.11.19".into()),
            finsafe_bin_digest: None,
        }
    }

    #[test]
    fn finsafe_without_read_root_refuses() {
        let bin = finsafe_fake();
        let selection = finsafe_selection(bin);
        let dir = tempfile::tempdir().unwrap();
        assert!(Reader::parse(vec![], &selection, dir.path()).is_err());
    }
}
