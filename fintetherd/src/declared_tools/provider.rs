use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use fintether_agent::hosts::{ApprovalDetail, DelegateCatalog, ToolProvider};
use fintether_protocol::task::{TaskResult, TaskStatus};
use fintether_protocol::tool::{ToolCallRequest, ToolDescriptor};
use parking_lot::RwLock;
use serde_json::{json, Value};
use tokio::sync::{watch, Semaphore};

use super::config::{ToolDecl, ToolKind};
use super::mcp_stdio::{audit_mcp_event, McpSession, McpToolEntry};
use super::process::{
    execution_summary, resolve_argv, run_command_tool, without_exec_meta, RunCommandContext,
};
use super::reload::ReloadingDeclaredTools;
use super::schema::validate_arguments;
use crate::finsafe::{exec_meta_finsafe, FinSafeInvoker, PolicyRoots};
use crate::host_tools::HostToolProvider;

pub struct CompositeToolProvider {
    pub fs: Arc<HostToolProvider>,
    declared: Arc<ReloadingDeclaredTools>,
    runtime: Arc<DeclaredRuntime>,
    finsafe: Option<Arc<dyn FinSafeInvoker>>,
    policy_roots: PolicyRoots,
    mcp_tools_notify: Arc<tokio::sync::Notify>,
    tools_change_notify: Arc<tokio::sync::Notify>,
}

struct DeclaredRuntime {
    mcp: RwLock<HashMap<String, Arc<McpSession>>>,
    mcp_flat_tools: RwLock<Vec<String>>,
    semaphores: RwLock<HashMap<String, Arc<Semaphore>>>,
}

impl CompositeToolProvider {
    pub fn new(
        fs: Arc<HostToolProvider>,
        declared: Arc<ReloadingDeclaredTools>,
        finsafe: Option<Arc<dyn FinSafeInvoker>>,
        policy_roots: PolicyRoots,
    ) -> Arc<Self> {
        let mcp_tools_notify = Arc::new(tokio::sync::Notify::new());
        let declared_tools_notify = declared.change_notify();
        let tools_change_notify = Arc::new(tokio::sync::Notify::new());
        {
            let merged = tools_change_notify.clone();
            let mcp = mcp_tools_notify.clone();
            let decl = declared_tools_notify.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = decl.notified() => merged.notify_waiters(),
                        _ = mcp.notified() => merged.notify_waiters(),
                    }
                }
            });
        }
        let this = Arc::new(Self {
            fs,
            declared: declared.clone(),
            runtime: Arc::new(DeclaredRuntime {
                mcp: RwLock::new(HashMap::new()),
                mcp_flat_tools: RwLock::new(vec![]),
                semaphores: RwLock::new(HashMap::new()),
            }),
            finsafe,
            policy_roots,
            mcp_tools_notify,
            tools_change_notify,
        });
        let weak = Arc::downgrade(&this);
        let notify = declared.change_notify();
        tokio::spawn(async move {
            let mut backoff_secs = 1u64;
            loop {
                notify.notified().await;
                if let Some(p) = weak.upgrade() {
                    match p
                        .runtime
                        .rebuild_mcp(&p.declared, p.finsafe.as_ref(), &p.policy_roots)
                        .await
                    {
                        Ok(()) => backoff_secs = 1,
                        Err(e) => {
                            tracing::warn!("mcp reload failed: {e:#}; retry in {backoff_secs}s");
                            tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                            backoff_secs = (backoff_secs * 2).min(60);
                            let _ = p
                                .runtime
                                .rebuild_mcp(&p.declared, p.finsafe.as_ref(), &p.policy_roots)
                                .await;
                        }
                    }
                    p.mcp_tools_notify.notify_waiters();
                }
            }
        });
        run_initial_mcp_rebuild(&this);
        this
    }

    fn find_decl(&self, name: &str) -> Option<ToolDecl> {
        let snap = self.declared.snapshot();
        snap.file.tools.iter().find(|t| t.name == name).cloned()
    }

    async fn find_mcp_tool(&self, name: &str) -> Option<(Arc<McpSession>, McpToolEntry)> {
        let sessions: Vec<Arc<McpSession>> = {
            let guard = self.runtime.mcp.read();
            guard.values().cloned().collect()
        };
        for session in sessions {
            let tools = session.list_tools().await;
            for t in tools {
                if t.full_name == name {
                    return Some((session.clone(), t));
                }
            }
        }
        None
    }

    fn semaphore(&self, name: &str, max: usize) -> Arc<Semaphore> {
        let mut g = self.runtime.semaphores.write();
        g.entry(name.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(max.max(1))))
            .clone()
    }

    pub fn tool_names(&self) -> Vec<String> {
        let mut names = vec![
            "surface_info".into(),
            "fs_list".into(),
            "fs_read".into(),
            "fs_write".into(),
            "fs_delete".into(),
        ];
        let snap = self.declared.snapshot();
        for t in &snap.file.tools {
            if t.kind == ToolKind::Command {
                names.push(t.name.clone());
            }
        }
        names.extend(self.runtime.mcp_flat_tools.read().clone());
        names.push("delegate_task".into());
        names
    }

    pub fn tools_version(&self) -> String {
        let mcp = self.runtime.mcp_flat_tools.read();
        let mcp_tag = if mcp.is_empty() {
            "mcp:pending".to_string()
        } else {
            format!("mcp:{}", mcp.join(","))
        };
        format!("{}|{}", self.declared.tools_version(), mcp_tag)
    }

    pub fn tools_change_notify(&self) -> Arc<tokio::sync::Notify> {
        self.tools_change_notify.clone()
    }
}

fn run_initial_mcp_rebuild(this: &Arc<CompositeToolProvider>) {
    let declared = this.declared.clone();
    let finsafe = this.finsafe.clone();
    let roots = this.policy_roots.clone();
    let runtime = this.runtime.clone();
    let mcp_notify = this.mcp_tools_notify.clone();
    let fut = async move {
        let result = runtime
            .rebuild_mcp(&declared, finsafe.as_ref(), &roots)
            .await;
        match &result {
            Ok(()) => {
                let flat = runtime.mcp_flat_tools.read().join(",");
                audit_mcp_event(
                    "_initial",
                    "rebuild_ok",
                    &format!("flat_tools={flat}"),
                    None,
                );
            }
            Err(e) => {
                audit_mcp_event("_initial", "rebuild_failed", &format!("{e:#}"), None);
                tracing::error!("initial mcp_stdio rebuild failed (fail-closed): {e:#}");
            }
        }
        mcp_notify.notify_waiters();
        result
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn(fut);
        }
        Err(_) => {
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("mcp initial rebuild runtime");
                let _ = rt.block_on(fut);
            });
        }
    }
}

impl DeclaredRuntime {
    async fn rebuild_mcp(
        &self,
        declared: &ReloadingDeclaredTools,
        finsafe: Option<&Arc<dyn FinSafeInvoker>>,
        roots: &PolicyRoots,
    ) -> anyhow::Result<()> {
        let snap = declared.snapshot();
        let mut command_names: std::collections::HashSet<String> = snap
            .file
            .tools
            .iter()
            .filter(|t| t.kind == ToolKind::Command)
            .map(|t| t.name.clone())
            .collect();
        command_names.insert("surface_info".into());
        command_names.insert("fs_list".into());
        command_names.insert("fs_read".into());
        command_names.insert("fs_write".into());
        command_names.insert("fs_delete".into());

        let mut map = HashMap::new();
        let mut flat = std::collections::HashSet::new();
        for t in &snap.file.tools {
            if t.kind != ToolKind::McpStdio {
                continue;
            }
            let session = match McpSession::spawn(t, finsafe, roots).await {
                Ok(s) => s,
                Err(e) => {
                    if finsafe.is_some() {
                        audit_mcp_event(&t.name, "spawn_failed", &format!("{e:#}"), None);
                        return Err(anyhow::anyhow!(
                            "mcp_stdio {} failed under finsafe (fail-closed): {e:#}",
                            t.name
                        ));
                    }
                    tracing::warn!("mcp_stdio {} failed start: {e:#}; skipping server", t.name);
                    continue;
                }
            };
            let mut server_ok = true;
            for e in session.list_tools().await {
                if command_names.contains(&e.full_name) {
                    tracing::warn!(
                        "mcp tool {:?} collides with command/builtin tool name; skipping server {}",
                        e.full_name,
                        t.name
                    );
                    session.kill().await;
                    server_ok = false;
                    break;
                }
                if !flat.insert(e.full_name.clone()) {
                    tracing::warn!(
                        "duplicate mcp flattened tool {:?}; skipping server {}",
                        e.full_name,
                        t.name
                    );
                    session.kill().await;
                    server_ok = false;
                    break;
                }
            }
            if server_ok {
                map.insert(t.name.clone(), session);
            }
        }

        let old: Vec<Arc<McpSession>> = self.mcp.write().drain().map(|(_, s)| s).collect();
        for s in old {
            s.kill().await;
        }
        let flat_vec: Vec<String> = flat.into_iter().collect();
        *self.mcp.write() = map;
        *self.mcp_flat_tools.write() = flat_vec;
        Ok(())
    }
}

#[async_trait]
impl ToolProvider for CompositeToolProvider {
    async fn list_tools(&self) -> anyhow::Result<Vec<ToolDescriptor>> {
        let mut out = self.fs.list_tools().await?;
        let snap = self.declared.snapshot();
        for t in &snap.file.tools {
            match t.kind {
                ToolKind::Command => {
                    out.push(ToolDescriptor {
                        name: t.name.clone(),
                        description: t.description.clone(),
                        intent: t.intent,
                        input_schema: t.input_schema.clone(),
                        long_running: t.long_running,
                    });
                }
                ToolKind::McpStdio => {
                    let session = {
                        let guard = self.runtime.mcp.read();
                        guard.get(&t.name).cloned()
                    };
                    if let Some(session) = session {
                        for e in session.list_tools().await {
                            out.push(ToolDescriptor {
                                name: e.full_name,
                                description: e.description.clone(),
                                intent: e.intent,
                                input_schema: e.input_schema.clone(),
                                long_running: false,
                            });
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    async fn call_tool(
        &self,
        request: &ToolCallRequest,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<Value> {
        if matches!(
            request.tool.as_str(),
            "surface_info" | "fs_list" | "fs_read" | "fs_write" | "fs_delete"
        ) {
            return self.fs.call_tool(request, cancel).await;
        }
        if let Some((session, entry)) = self.find_mcp_tool(&request.tool).await {
            validate_arguments(&entry.input_schema, &request.arguments)?;
            let mut backoff_secs = 1u64;
            let mut result = None;
            for attempt in 0..6 {
                if !session.is_alive().await && attempt > 0 {
                    session.respawn().await.map_err(|e| {
                        anyhow::anyhow!("mcp_stdio {} respawn failed: {e:#}", session.server_name())
                    })?;
                }
                match session
                    .call_tool(&entry.mcp_name, request.arguments.clone())
                    .await
                {
                    Ok(v) => {
                        result = Some(v);
                        break;
                    }
                    Err(e) if McpSession::looks_like_dead_session(&e) && attempt + 1 < 6 => {
                        tracing::warn!(
                            tool = %request.tool,
                            attempt,
                            "mcp_stdio session dead; respawning in {backoff_secs}s"
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                        session.respawn().await?;
                        backoff_secs = (backoff_secs * 2).min(30);
                    }
                    Err(e) => return Err(e),
                }
            }
            let result =
                result.ok_or_else(|| anyhow::anyhow!("mcp tool call failed after retries"))?;
            let meta = session.spawn_exec_meta().await;
            let resolved = meta
                .resolved_spawn_command
                .clone()
                .unwrap_or_else(|| format!("mcp:{} {}", entry.mcp_name, request.tool));
            let (backend, digest) = if meta.executed_via_finsafe {
                ("finsafe", meta.policy_digest.as_deref())
            } else {
                ("builtin", None)
            };
            let selected = if self.finsafe.is_some() {
                "finsafe"
            } else {
                "builtin"
            };
            let exec = exec_meta_finsafe(0, &resolved, digest, backend, selected);
            return Ok(json!({
                "mcp": result,
                "__fintether_exec": exec,
            }));
        }
        let Some(decl) = self.find_decl(&request.tool) else {
            anyhow::bail!("unknown declared tool {}", request.tool);
        };
        if decl.kind != ToolKind::Command {
            anyhow::bail!("invalid tool kind for {}", request.tool);
        }
        validate_arguments(&decl.input_schema, &request.arguments)?;
        let argv = resolve_argv(&decl.args_template, &request.arguments)?;
        let sem = self.semaphore(&decl.name, decl.max_concurrency);
        let _permit = sem.acquire().await?;
        let ctx = RunCommandContext {
            finsafe: self.finsafe.clone(),
            policy_roots: self.policy_roots.clone(),
            finsafe_workspace_task: false,
            finsafe_environment_prep: false,
            finsafe_environment_https_fetch: false,
            finsafe_task_network: "none".into(),
        };
        let res = run_command_tool(&decl, argv, cancel, &ctx).await?;
        if res.value.get("cancelled").and_then(|v| v.as_bool()) == Some(true) {
            return Ok(res.value);
        }
        if res.timed_out {
            anyhow::bail!("timed_out");
        }
        if res.exit_code != 0 {
            anyhow::bail!("exit_code={}", res.exit_code);
        }
        Ok(res.value)
    }
}

#[async_trait]
impl DelegateCatalog for CompositeToolProvider {
    async fn list_delegate_targets(&self) -> anyhow::Result<Vec<String>> {
        let snap = self.declared.snapshot();
        Ok(snap
            .file
            .tools
            .iter()
            .filter(|t| t.long_running && t.kind == ToolKind::Command)
            .map(|t| t.name.clone())
            .collect())
    }

    async fn run_delegate(
        &self,
        call_id: &str,
        bot: &str,
        goal: &str,
        _deadline_unix_ms: i64,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<TaskResult> {
        let decl = self
            .find_decl(bot)
            .filter(|t| t.long_running && t.kind == ToolKind::Command)
            .ok_or_else(|| anyhow::anyhow!("unknown long_running tool {bot}"))?;
        let args = json!({ "goal": goal, "call_id": call_id });
        validate_arguments(&decl.input_schema, &args)?;
        let argv = resolve_argv(&decl.args_template, &args)?;
        let ctx = RunCommandContext {
            finsafe: self.finsafe.clone(),
            policy_roots: self.policy_roots.clone(),
            finsafe_workspace_task: false,
            finsafe_environment_prep: false,
            finsafe_environment_https_fetch: false,
            finsafe_task_network: "none".into(),
        };
        let res = run_command_tool(&decl, argv, cancel, &ctx).await?;
        let status = if res.timed_out {
            TaskStatus::TimedOut
        } else if res.exit_code == 0 {
            TaskStatus::Succeeded
        } else {
            TaskStatus::Failed
        };
        let summary = execution_summary(&res.program, res.arg_count);
        let value = without_exec_meta(res.value);
        Ok(TaskResult {
            call_id: call_id.to_string(),
            status,
            summary: Some(summary),
            outputs: vec![value],
            local_audit_refs: vec![],
            steps_n: Some(1),
        })
    }
}

pub struct DeclaredToolsApprovalDetail {
    provider: Arc<CompositeToolProvider>,
}

impl DeclaredToolsApprovalDetail {
    pub fn new(provider: Arc<CompositeToolProvider>) -> Self {
        Self { provider }
    }
}

impl ApprovalDetail for DeclaredToolsApprovalDetail {
    fn approval_summary(&self, request: &ToolCallRequest) -> Option<String> {
        let decl = self.provider.find_decl(&request.tool)?;
        let argv = resolve_argv(&decl.args_template, &request.arguments).ok()?;
        Some(format!(
            "tool={} intent={:?} cmd={} {}",
            request.tool,
            decl.intent,
            decl.command,
            argv.join(" ")
        ))
    }

    fn resolved_invocation(&self, request: &ToolCallRequest) -> Option<String> {
        let decl = self.provider.find_decl(&request.tool)?;
        let argv = resolve_argv(&decl.args_template, &request.arguments).ok()?;
        Some(format!("{} {}", decl.command, argv.join(" ")))
    }
}

pub struct ChainedApprovalDetail {
    pub fs: crate::host_tools::HostApprovalDetail,
    pub declared: DeclaredToolsApprovalDetail,
}

impl ApprovalDetail for ChainedApprovalDetail {
    fn approval_summary(&self, request: &ToolCallRequest) -> Option<String> {
        self.fs
            .approval_summary(request)
            .or_else(|| self.declared.approval_summary(request))
    }

    fn resolved_invocation(&self, request: &ToolCallRequest) -> Option<String> {
        self.declared
            .resolved_invocation(request)
            .or_else(|| self.fs.resolved_invocation(request))
    }
}
