use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::VerifyingKey;
use fintether_protocol::auth::{hello_proof_signable_bytes, DeviceAuthChallenge, DeviceAuthProof};
use fintether_protocol::envelope::{
    now_ms, validate_timestamp, Envelope, EnvelopePayload, McpFrame, SignablePayload,
    PROTOCOL_VERSION,
};
use fintether_protocol::hello::{DeviceHello, DeviceWelcome};
use fintether_protocol::keys::{device_id_from_public, verify_signature};
use fintether_protocol::session_policy::{MAX_DELEGATE_GOAL_BYTES, MAX_INTENT_LEN};
use fintether_protocol::task::{
    DelegateTaskParams, TaskAccepted, TaskProgress, TaskProgressPhase, TaskResult, TaskStatus,
};
use fintether_protocol::tool::{ToolCallRequest, ToolIntent};
use fintether_protocol::ErrorCode;
use fintether_protocol::WS_FRAME_CHANNEL_CAP;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use tracing::warn;

use crate::allowlist::{
    check_tool_allowed, destructive_always_confirm, enforce_declared_intent,
    intent_requires_approval, scope_permits_tool,
};
use crate::audit::hash_json;
use crate::hosts::{
    ApprovalDecision, ApprovalUi, AuditRecord, AuditSink, BotRunner, BotTask, DelegateCatalog,
    KeyStore, PolicySource, ToolProvider,
};
use crate::transport::{Transport, TransportSession};

pub const DELEGATE_TASK_TOOL: &str = "delegate_task";
pub const CANCEL_TASK_TOOL: &str = "cancel_task";

#[derive(Clone)]
pub struct AgentConfig {
    pub gateway_url: String,
    pub device_token: String,
    pub connection_count: u64,
    pub gateway_public_key: Option<VerifyingKey>,
    pub heartbeat_interval: Duration,
}

#[derive(Clone)]
pub struct AgentHosts {
    pub tools: Arc<dyn ToolProvider>,
    /// Integrator-only (external execution backend). Not used by stock `fintetherd`.
    pub bots: Option<Arc<dyn BotRunner>>,
    pub delegate: Option<Arc<dyn DelegateCatalog>>,
    pub approval: Arc<dyn ApprovalUi>,
    pub keys: Arc<dyn KeyStore>,
    pub audit: Arc<dyn AuditSink>,
    pub policy: Option<Arc<dyn PolicySource>>,
    pub policy_change: Option<Arc<tokio::sync::Notify>>,
    pub approval_detail: Option<Arc<dyn crate::hosts::ApprovalDetail>>,
}

struct CallCache {
    responses: HashMap<String, Value>,
}

struct RunningTaskCancel {
    cancel_tx: watch::Sender<bool>,
    finished: Arc<tokio::sync::Notify>,
}

async fn await_running_tasks(tasks: Vec<RunningTaskCancel>) {
    for t in tasks {
        let wait = async {
            t.finished.notified().await;
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), wait).await;
    }
}

pub struct Agent {
    config: AgentConfig,
    hosts: AgentHosts,
    seq: tokio::sync::Mutex<u64>,
    connection_count: u64,
    processed_calls: tokio::sync::Mutex<CallCache>,
    gateway_pk: tokio::sync::Mutex<Option<VerifyingKey>>,
    outbound: mpsc::Sender<Envelope>,
    auth_challenge: tokio::sync::Mutex<Option<DeviceAuthChallenge>>,
    auth_welcome: tokio::sync::Mutex<Option<DeviceWelcome>>,
    challenge_notify: Arc<tokio::sync::Notify>,
    welcome_notify: Arc<tokio::sync::Notify>,
    authenticated: tokio::sync::Mutex<bool>,
    enrolled_user_id: tokio::sync::Mutex<Option<String>>,
    running_tasks: tokio::sync::Mutex<HashMap<String, RunningTaskCancel>>,
}

pub struct AgentHandle {
    pub join: tokio::task::JoinHandle<anyhow::Result<()>>,
    pub shutdown: watch::Sender<bool>,
}

impl Agent {
    pub fn device_id(&self) -> String {
        device_id_from_public(&self.hosts.keys.public_key())
    }

    pub async fn run_with_transport<T: Transport + 'static>(
        config: AgentConfig,
        hosts: AgentHosts,
        transport: Arc<T>,
    ) -> anyhow::Result<AgentHandle> {
        let session = transport.connect(&config.gateway_url).await?;
        Self::run_with_session(config, hosts, session).await
    }

    pub async fn run_with_session(
        config: AgentConfig,
        hosts: AgentHosts,
        mut session: TransportSession,
    ) -> anyhow::Result<AgentHandle> {
        let (out_tx, mut out_rx) = mpsc::channel(WS_FRAME_CHANNEL_CAP);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let policy_change = hosts.policy_change.clone();
        let agent = Arc::new(Agent {
            config: config.clone(),
            hosts,
            seq: tokio::sync::Mutex::new(0),
            connection_count: config.connection_count,
            processed_calls: tokio::sync::Mutex::new(CallCache {
                responses: HashMap::new(),
            }),
            gateway_pk: tokio::sync::Mutex::new(config.gateway_public_key),
            outbound: out_tx,
            auth_challenge: tokio::sync::Mutex::new(None),
            auth_welcome: tokio::sync::Mutex::new(None),
            challenge_notify: Arc::new(tokio::sync::Notify::new()),
            welcome_notify: Arc::new(tokio::sync::Notify::new()),
            authenticated: tokio::sync::Mutex::new(false),
            enrolled_user_id: tokio::sync::Mutex::new(None),
            running_tasks: tokio::sync::Mutex::new(HashMap::new()),
        });

        let agent_io = agent.clone();
        let mut shutdown_rx_io = shutdown_rx.clone();
        let io_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx_io.changed() => {
                        if *shutdown_rx_io.borrow() {
                            agent_io.cancel_all_running_tasks().await;
                            break;
                        }
                    }
                    Some(env) = out_rx.recv() => {
                        let text = serde_json::to_string(&env)?;
                        session.sink.send_text(text).await?;
                    }
                    msg = session.stream.next_text() => {
                        let Some(text) = msg? else { break; };
                        let env: Envelope = serde_json::from_str(&text)?;
                        let agent_io = agent_io.clone();
                        tokio::spawn(async move {
                            if let Err(e) = agent_io.handle_inbound(env).await {
                                tracing::warn!("inbound handling error: {e}");
                            }
                        });
                    }
                }
            }
            Ok::<_, anyhow::Error>(())
        });

        let agent_run = agent.clone();
        let mut shutdown_run = shutdown_rx.clone();
        let run_task = tokio::spawn(async move {
            agent_run.handshake().await?;
            let hb = agent_run.config.heartbeat_interval;
            let mut interval = tokio::time::interval(hb);
            loop {
                tokio::select! {
                    _ = shutdown_run.changed() => {
                        if *shutdown_run.borrow() { break; }
                    }
                    _ = interval.tick() => {
                        agent_run.send_heartbeat().await?;
                    }
                    _ = async {
                        match &policy_change {
                            Some(n) => n.notified().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        agent_run.send_heartbeat().await?;
                    }
                }
            }
            Ok::<_, anyhow::Error>(())
        });

        let agent_cleanup = agent.clone();
        let join = tokio::spawn(async move {
            let result = tokio::select! {
                r = io_task => r,
                r = run_task => r,
            };
            // run_task returns immediately on shutdown; if it wins this select,
            // io_task is aborted and may never reach cancel_all_running_tasks.
            // Linux can still reap the direct child via PR_SET_PDEATHSIG;
            // macOS cannot, so cleanup must always run here before exit.
            agent_cleanup.cancel_all_running_tasks().await;
            result??;
            Ok(())
        });

        Ok(AgentHandle {
            join,
            shutdown: shutdown_tx,
        })
    }

    async fn handshake(&self) -> anyhow::Result<()> {
        let tools = self.hosts.tools.list_tools().await?;
        let policy_version = if let Some(p) = &self.hosts.policy {
            p.policy_version().await?
        } else {
            None
        };
        let pk = self.hosts.keys.public_key();
        let hello = DeviceHello {
            v: PROTOCOL_VERSION,
            device_id: device_id_from_public(&pk),
            public_key: hex::encode(pk.as_bytes()),
            connection_count: self.connection_count,
            token: self.config.device_token.clone(),
            tools,
            policy_version,
            paused_request_ids: vec![],
            workspace_roots: None,
            display_name: None,
        };
        self.send_payload(EnvelopePayload::Hello(hello), ulid::Ulid::new().to_string())
            .await?;

        let challenge = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                self.challenge_notify.notified().await;
                if let Some(c) = self.auth_challenge.lock().await.clone() {
                    return c;
                }
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("auth challenge timeout"))?;

        let ts = now_ms();
        let bytes = hello_proof_signable_bytes(
            &challenge.nonce,
            &challenge.device_id,
            challenge.connection_count,
            ts,
        );
        let sig = self.hosts.keys.sign(&bytes);
        let proof = DeviceAuthProof {
            v: PROTOCOL_VERSION,
            device_id: challenge.device_id,
            nonce: challenge.nonce,
            connection_count: challenge.connection_count,
            ts_unix_ms: ts,
            signature: B64.encode(sig),
        };
        self.send_payload(
            EnvelopePayload::AuthProof(proof),
            ulid::Ulid::new().to_string(),
        )
        .await?;

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                self.welcome_notify.notified().await;
                if self.auth_welcome.lock().await.is_some() {
                    return Ok::<_, anyhow::Error>(());
                }
            }
        })
        .await??;

        *self.authenticated.lock().await = true;
        Ok(())
    }

    async fn send_heartbeat(&self) -> anyhow::Result<()> {
        let seq = {
            let mut s = self.seq.lock().await;
            *s += 1;
            *s
        };
        let policy_version = match &self.hosts.policy {
            Some(p) => p.policy_version().await.ok().flatten(),
            None => None,
        };
        self.send_payload(
            EnvelopePayload::Heartbeat {
                seq,
                policy_version,
                display_name: None,
            },
            ulid::Ulid::new().to_string(),
        )
        .await
    }

    async fn send_payload(&self, payload: EnvelopePayload, call_id: String) -> anyhow::Result<()> {
        let seq = {
            let mut s = self.seq.lock().await;
            *s += 1;
            *s
        };
        let device_id = self.device_id();
        let mut env = Envelope {
            v: PROTOCOL_VERSION,
            device_id,
            seq,
            ts_unix_ms: now_ms(),
            call_id,
            sig: None,
            payload,
        };
        let bytes = env.signable_bytes()?;
        let sig = self.hosts.keys.sign(&bytes);
        env.sig = Some(B64.encode(sig));
        self.outbound
            .send(env)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }

    async fn verify_gateway_envelope(&self, env: &Envelope) -> anyhow::Result<()> {
        let pinned = self.config.gateway_public_key;
        let pk = pinned.or(*self.gateway_pk.lock().await);
        let Some(pk) = pk else {
            if !crate::tls_client::plaintext_allowed() {
                anyhow::bail!("refusing unsigned gateway frames without pinned gateway key");
            }
            return Ok(());
        };
        let Some(ref sig_b64) = env.sig else {
            anyhow::bail!("unsigned gateway frame");
        };
        let bytes = env.signable_bytes()?;
        let sig = B64.decode(sig_b64).unwrap_or_default();
        if !verify_signature(&pk, &bytes, &sig) {
            anyhow::bail!("invalid gateway signature");
        }
        Ok(())
    }

    async fn handle_inbound(self: Arc<Self>, env: Envelope) -> anyhow::Result<()> {
        if !validate_timestamp(env.ts_unix_ms, now_ms()) {
            warn!("stale envelope ts={}", env.ts_unix_ms);
            return Ok(());
        }

        let needs_sig = matches!(
            env.payload,
            EnvelopePayload::AuthChallenge(_)
                | EnvelopePayload::Welcome(_)
                | EnvelopePayload::Mcp(_)
        ) || *self.authenticated.lock().await;

        if needs_sig {
            self.verify_gateway_envelope(&env).await?;
        }

        match env.payload {
            EnvelopePayload::AuthChallenge(c) => {
                *self.auth_challenge.lock().await = Some(c);
                self.challenge_notify.notify_waiters();
            }
            EnvelopePayload::Welcome(w) => {
                let pk_bytes = hex::decode(&w.gateway_public_key)?;
                if pk_bytes.len() == 32 {
                    let arr: [u8; 32] = pk_bytes.try_into().unwrap();
                    let welcome_pk = VerifyingKey::from_bytes(&arr)?;
                    if let Some(pinned) = self.config.gateway_public_key {
                        if pinned != welcome_pk {
                            anyhow::bail!("welcome gateway key does not match pin");
                        }
                    } else {
                        *self.gateway_pk.lock().await = Some(welcome_pk);
                    }
                }
                if let Some(uid) = &w.enrolled_user_id {
                    *self.enrolled_user_id.lock().await = Some(uid.clone());
                }
                *self.auth_welcome.lock().await = Some(w.clone());
                self.welcome_notify.notify_waiters();
            }
            EnvelopePayload::Mcp(frame) => {
                if !*self.authenticated.lock().await {
                    return Ok(());
                }
                self.clone().handle_mcp(frame).await?;
            }
            EnvelopePayload::Error { code, message } => {
                warn!("gateway error {}: {}", code, message);
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_mcp(self: &Arc<Self>, frame: McpFrame) -> anyhow::Result<()> {
        let Some(method) = frame.method else {
            return Ok(());
        };
        if method == "tools/call" {
            let params = frame.params.unwrap_or(json!({}));
            self.handle_tool_call(params).await?;
        }
        Ok(())
    }

    fn intent_label(intent: ToolIntent) -> String {
        format!("{intent:?}").to_lowercase()
    }

    fn path_from_args(arguments: &Value) -> Option<String> {
        arguments
            .get("path")
            .and_then(|v| v.as_str())
            .map(String::from)
    }

    async fn device_audit(&self, record: AuditRecord) {
        if record.args_hash.is_empty() && record.call_id.len() > 8 {
            // leave empty for non-tool events
        }
        let _ = self.hosts.audit.append(record).await;
    }

    async fn register_task_cancel(
        &self,
        call_id: &str,
    ) -> (watch::Receiver<bool>, Arc<tokio::sync::Notify>) {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let finished = Arc::new(tokio::sync::Notify::new());
        self.running_tasks.lock().await.insert(
            call_id.to_string(),
            RunningTaskCancel {
                cancel_tx,
                finished: finished.clone(),
            },
        );
        (cancel_rx, finished)
    }

    async fn finish_task_cancel(&self, call_id: &str, finished: &Arc<tokio::sync::Notify>) {
        self.running_tasks.lock().await.remove(call_id);
        finished.notify_waiters();
    }

    async fn send_async_task_result(
        &self,
        call_id: &str,
        status: TaskStatus,
        summary: impl Into<String>,
    ) -> anyhow::Result<()> {
        let result = TaskResult {
            call_id: call_id.to_string(),
            status,
            summary: Some(summary.into()),
            outputs: vec![],
            local_audit_refs: vec![],
            steps_n: None,
        };
        self.send_payload(EnvelopePayload::TaskResult(result), call_id.to_string())
            .await
    }

    async fn maybe_task_deny(
        &self,
        request: &ToolCallRequest,
        long_running: bool,
        status: TaskStatus,
        summary: &str,
    ) -> anyhow::Result<()> {
        if request.report_task_on_deny || long_running {
            self.send_async_task_result(&request.call_id, status, summary)
                .await?;
        }
        Ok(())
    }

    async fn cancel_running_task(&self, call_id: &str) -> bool {
        if let Some(entry) = self.running_tasks.lock().await.get(call_id) {
            let _ = entry.cancel_tx.send(true);
            return true;
        }
        false
    }

    async fn cancel_all_running_tasks(&self) {
        // Send cancel before draining so an abort mid-cleanup still leaves
        // entries for a later pass. The watch send is what arms kill_tree.
        let tasks: Vec<_> = {
            let mut map = self.running_tasks.lock().await;
            for entry in map.values() {
                let _ = entry.cancel_tx.send(true);
            }
            map.drain().map(|(_, e)| e).collect()
        };
        await_running_tasks(tasks).await;
    }

    fn strip_exec_meta(val: &mut Value) -> Option<AuditRecord> {
        let exec = val.get("__fintether_exec")?.clone();
        val.as_object_mut()?.remove("__fintether_exec");
        Some(AuditRecord {
            call_id: String::new(),
            kind: String::new(),
            args_hash: String::new(),
            result_hash: None,
            decision: String::new(),
            tool: None,
            intent: None,
            path: None,
            tenant: None,
            detail: None,
            exit_code: exec
                .get("exit_code")
                .and_then(|v| v.as_i64())
                .map(|n| n as i32),
            output_bytes: exec.get("output_bytes").and_then(|v| v.as_u64()),
            duration_ms: exec.get("duration_ms").and_then(|v| v.as_u64()),
            timed_out: exec.get("timed_out").and_then(|v| v.as_bool()),
            resolved_command: exec
                .get("resolved_command")
                .and_then(|v| v.as_str())
                .map(String::from),
            execution_backend: exec
                .get("execution_backend")
                .and_then(|v| v.as_str())
                .map(String::from),
            policy_digest: exec
                .get("policy_digest")
                .and_then(|v| v.as_str())
                .map(String::from),
            selected_backend: exec
                .get("selected_backend")
                .and_then(|v| v.as_str())
                .map(String::from),
        })
    }

    async fn handle_tool_call(self: &Arc<Self>, params: Value) -> anyhow::Result<()> {
        let call_id = params
            .get("call_id")
            .or_else(|| params.get("name").and_then(|_| params.get("call_id")))
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| {
                params
                    .get("arguments")
                    .and_then(|a| a.get("call_id"))
                    .and_then(|v| v.as_str())
                    .map(String::from)
            });

        let tool = params
            .get("tool")
            .or_else(|| params.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
        let call_id = call_id.unwrap_or_else(|| ulid::Ulid::new().to_string());

        let cached = self.processed_calls.lock().await;
        let prev = cached.responses.get(&call_id).cloned();
        drop(cached);
        if let Some(prev) = prev {
            self.reply_tool_result(&call_id, prev).await?;
            return Ok(());
        }

        let tenant = params
            .get("tenant")
            .and_then(|v| v.as_str())
            .map(String::from);
        let caller_user_id = params
            .get("caller_user_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        if tool == CANCEL_TASK_TOOL {
            let target = arguments
                .get("call_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let cancelled = self.cancel_running_task(target).await;
            return self
                .reply_tool_result(
                    &call_id,
                    json!({ "cancelled": cancelled, "call_id": target }),
                )
                .await;
        }

        if tool == DELEGATE_TASK_TOOL {
            self.handle_delegate(call_id, arguments, tenant, caller_user_id)
                .await?;
            return Ok(());
        }

        if params
            .get("intent")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.len() > MAX_INTENT_LEN)
        {
            return self
                .reply_tool_error(&call_id, ErrorCode::Malformed, "intent exceeds max length")
                .await;
        }

        let requested_intent = match params
            .get("intent")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
        {
            Some(i) => i,
            None => {
                return self
                    .reply_tool_error(&call_id, ErrorCode::Malformed, "missing or invalid intent")
                    .await;
            }
        };

        let tenant = params
            .get("tenant")
            .and_then(|v| v.as_str())
            .map(String::from);
        let caller_user_id = params
            .get("caller_user_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        let request = ToolCallRequest {
            call_id: call_id.clone(),
            tool: tool.clone(),
            arguments: arguments.clone(),
            intent: requested_intent,
            deadline_unix_ms: params.get("deadline_unix_ms").and_then(|v| v.as_i64()),
            tenant: tenant.clone(),
            caller_user_id: caller_user_id.clone(),
            report_task_on_deny: false,
        };

        if let (Some(enrolled), Some(caller)) = (
            self.enrolled_user_id.lock().await.clone(),
            caller_user_id.as_ref(),
        ) {
            if enrolled != *caller {
                self.device_audit(AuditRecord {
                    call_id: call_id.clone(),
                    kind: "cross_tenant_forbidden".into(),
                    args_hash: hash_json(&arguments),
                    result_hash: None,
                    decision: "rejected".into(),
                    tool: Some(tool.clone()),
                    intent: Some(Self::intent_label(requested_intent)),
                    path: Self::path_from_args(&arguments),
                    tenant: tenant.clone(),
                    detail: Some(format!(
                        "caller_user_id={caller} enrolled_user_id={enrolled}"
                    )),
                    exit_code: None,
                    output_bytes: None,
                    duration_ms: None,
                    timed_out: None,
                    resolved_command: None,
                    execution_backend: None,
                    policy_digest: None,
                    selected_backend: None,
                })
                .await;
                return self
                    .reply_tool_error(
                        &call_id,
                        ErrorCode::Unauthorized,
                        "cross-tenant call forbidden on device",
                    )
                    .await;
            }
        }

        self.clone().execute_tool_call(request).await
    }

    async fn handle_delegate(
        self: &Arc<Self>,
        call_id: String,
        mut arguments: Value,
        tenant: Option<String>,
        caller_user_id: Option<String>,
    ) -> anyhow::Result<()> {
        if let Some(obj) = arguments.as_object_mut() {
            obj.entry("v").or_insert(json!(1));
            obj.entry("call_id").or_insert(json!(call_id.clone()));
        }
        let task: DelegateTaskParams = match serde_json::from_value(arguments.clone()) {
            Ok(t) => t,
            Err(e) => {
                return self
                    .reply_tool_error(&call_id, ErrorCode::Malformed, &e.to_string())
                    .await;
            }
        };

        if task.goal.len() > MAX_DELEGATE_GOAL_BYTES {
            let result = TaskResult {
                call_id: call_id.clone(),
                status: TaskStatus::Failed,
                summary: Some("goal exceeds max length".into()),
                outputs: vec![],
                local_audit_refs: vec![],
                steps_n: None,
            };
            self.send_payload(EnvelopePayload::TaskResult(result), call_id.clone())
                .await?;
            return Ok(());
        }

        if !scope_permits_tool(&task.bot, &task.scope.tools_allow) {
            self.device_audit(AuditRecord {
                call_id: call_id.clone(),
                kind: "scope_rejected".into(),
                args_hash: hash_json(&arguments),
                result_hash: None,
                decision: "rejected".into(),
                tool: Some(task.bot.clone()),
                intent: Some(Self::intent_label(task.scope.intent_max)),
                path: None,
                tenant: tenant.clone(),
                detail: Some("bot not in scope tools_allow".into()),
                exit_code: None,
                output_bytes: None,
                duration_ms: None,
                timed_out: None,
                resolved_command: None,
                execution_backend: None,
                policy_digest: None,
                selected_backend: None,
            })
            .await;
            let result = TaskResult {
                call_id: call_id.clone(),
                status: TaskStatus::Failed,
                summary: Some("bot not in scope tools_allow".into()),
                outputs: vec![],
                local_audit_refs: vec![],
                steps_n: None,
            };
            self.send_payload(EnvelopePayload::TaskResult(result), call_id.clone())
                .await?;
            return Ok(());
        }

        if now_ms() > task.deadline_unix_ms {
            let result = TaskResult {
                call_id: call_id.clone(),
                status: TaskStatus::TimedOut,
                summary: Some("task expired before execution".into()),
                outputs: vec![],
                local_audit_refs: vec![],
                steps_n: None,
            };
            self.send_payload(EnvelopePayload::TaskResult(result), call_id.clone())
                .await?;
            return Ok(());
        }

        if self.hosts.delegate.is_some() {
            let tools = self.hosts.tools.list_tools().await.unwrap_or_default();
            let declared_intent = tools
                .iter()
                .find(|t| t.name == task.bot)
                .map(|d| d.intent)
                .unwrap_or(task.scope.intent_max);
            let intent = task.caller_intent.unwrap_or(declared_intent);
            let request = ToolCallRequest {
                call_id: task.call_id.clone(),
                tool: task.bot.clone(),
                arguments: json!({ "goal": task.goal, "call_id": task.call_id }),
                intent,
                deadline_unix_ms: Some(task.deadline_unix_ms),
                tenant,
                caller_user_id: caller_user_id.clone(),
                report_task_on_deny: true,
            };
            if let (Some(enrolled), Some(caller)) = (
                self.enrolled_user_id.lock().await.clone(),
                caller_user_id.as_ref(),
            ) {
                if enrolled != *caller {
                    self.device_audit(AuditRecord {
                        call_id: call_id.clone(),
                        kind: "cross_tenant_forbidden".into(),
                        args_hash: hash_json(&request.arguments),
                        result_hash: None,
                        decision: "rejected".into(),
                        tool: Some(request.tool.clone()),
                        intent: Some(Self::intent_label(request.intent)),
                        path: None,
                        tenant: request.tenant.clone(),
                        detail: Some(format!(
                            "caller_user_id={caller} enrolled_user_id={enrolled}"
                        )),
                        exit_code: None,
                        output_bytes: None,
                        duration_ms: None,
                        timed_out: None,
                        resolved_command: None,
                        execution_backend: None,
                        policy_digest: None,
                        selected_backend: None,
                    })
                    .await;
                    return self
                        .reply_tool_error(
                            &call_id,
                            ErrorCode::Unauthorized,
                            "cross-tenant call forbidden on device",
                        )
                        .await;
                }
            }
            return self.clone().execute_tool_call(request).await;
        }

        let bots = if let Some(b) = &self.hosts.bots {
            b.list_bots().await.unwrap_or_default()
        } else {
            vec![]
        };
        if !bots.iter().any(|b| b == &task.bot) {
            return self
                .reply_tool_error(
                    &call_id,
                    ErrorCode::Malformed,
                    &format!("unknown bot {}", task.bot),
                )
                .await;
        }

        let accepted = TaskAccepted {
            call_id: call_id.clone(),
            status: "accepted".into(),
        };
        let accepted_val = serde_json::to_value(&accepted)?;
        {
            self.processed_calls
                .lock()
                .await
                .responses
                .insert(call_id.clone(), accepted_val.clone());
        }
        self.reply_tool_result(&call_id, accepted_val).await?;

        let (cancel_rx, finished) = self.register_task_cancel(&task.call_id).await;
        let task_clone = task.clone();
        let run_call_id = task.call_id.clone();
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let _ = this.clone().run_delegate_task(task_clone, cancel_rx).await;
            this.finish_task_cancel(&run_call_id, &finished).await;
        });
        Ok(())
    }

    async fn run_delegate_task(
        self: Arc<Self>,
        task: DelegateTaskParams,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let progress_cb = {
            let agent = self.clone();
            let call_id = task.call_id.clone();
            Arc::new(move |p: TaskProgress| {
                let agent = agent.clone();
                let call_id = call_id.clone();
                tokio::spawn(async move {
                    let _ = agent
                        .send_payload(EnvelopePayload::TaskProgress(p), call_id)
                        .await;
                });
            })
        };

        progress_cb(TaskProgress {
            call_id: task.call_id.clone(),
            seq: 1,
            phase: TaskProgressPhase::Accepted,
            note: None,
            pct: None,
        });

        if !scope_permits_tool(&task.bot, &task.scope.tools_allow) {
            let result = TaskResult {
                call_id: task.call_id.clone(),
                status: TaskStatus::Failed,
                summary: Some("bot not in scope tools_allow".into()),
                outputs: vec![],
                local_audit_refs: vec![],
                steps_n: None,
            };
            self.finish_delegate(result).await?;
            return Ok(());
        }

        let bot_task = BotTask {
            call_id: task.call_id.clone(),
            bot: task.bot.clone(),
            goal: task.goal.clone(),
            scope: task.scope.clone(),
            deadline_unix_ms: task.deadline_unix_ms,
        };

        let bots = self
            .hosts
            .bots
            .as_ref()
            .expect("bots runner for legacy delegate");
        let result = bots.run_task(bot_task, progress_cb, cancel).await?;
        self.finish_delegate(result).await
    }

    async fn run_long_running_tool(
        self: Arc<Self>,
        request: ToolCallRequest,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let started = std::time::Instant::now();
        let result = self.hosts.tools.call_tool(&request, cancel).await;
        let duration_ms = started.elapsed().as_millis() as u64;
        match result {
            Ok(mut val) => {
                let exec_meta = Self::strip_exec_meta(&mut val);
                let rh = hash_json(&val);
                let was_cancelled = val.get("cancelled").and_then(|v| v.as_bool()) == Some(true);
                let was_timeout = exec_meta.as_ref().and_then(|m| m.timed_out) == Some(true);
                let failed_exit = exec_meta
                    .as_ref()
                    .and_then(|m| m.exit_code)
                    .map(|c| c != 0)
                    .unwrap_or(false);
                let failed = was_timeout || failed_exit;
                let mut audit = AuditRecord {
                    call_id: request.call_id.clone(),
                    kind: "tool_call".into(),
                    args_hash: hash_json(&request.arguments),
                    result_hash: Some(rh),
                    decision: if failed { "error".into() } else { "ok".into() },
                    tool: Some(request.tool.clone()),
                    intent: Some(Self::intent_label(request.intent)),
                    path: Self::path_from_args(&request.arguments),
                    tenant: request.tenant.clone(),
                    detail: if was_timeout {
                        Some("timed_out".into())
                    } else if failed_exit {
                        Some(format!(
                            "exit_code={}",
                            exec_meta.as_ref().and_then(|m| m.exit_code).unwrap_or(-1)
                        ))
                    } else {
                        None
                    },
                    exit_code: None,
                    output_bytes: None,
                    duration_ms: Some(duration_ms),
                    timed_out: None,
                    resolved_command: None,
                    execution_backend: None,
                    policy_digest: None,
                    selected_backend: None,
                };
                if let Some(m) = exec_meta {
                    audit.exit_code = m.exit_code;
                    audit.output_bytes = m.output_bytes;
                    audit.duration_ms = m.duration_ms.or(Some(duration_ms));
                    audit.timed_out = m.timed_out;
                    audit.resolved_command = m.resolved_command;
                    audit.execution_backend = m.execution_backend;
                    audit.policy_digest = m.policy_digest;
                    audit.selected_backend = m.selected_backend;
                }
                self.device_audit(audit).await;
                let (status, summary) = if was_cancelled {
                    (TaskStatus::Cancelled, "cancelled".to_string())
                } else if was_timeout {
                    (TaskStatus::TimedOut, "timed_out".to_string())
                } else if failed_exit {
                    (TaskStatus::Failed, "non-zero exit".to_string())
                } else {
                    (TaskStatus::Succeeded, "completed".to_string())
                };
                let task_result = TaskResult {
                    call_id: request.call_id.clone(),
                    status,
                    summary: Some(summary),
                    outputs: vec![val],
                    local_audit_refs: vec![],
                    steps_n: Some(1),
                };
                self.finish_delegate(task_result).await
            }
            Err(e) => {
                self.device_audit(AuditRecord {
                    call_id: request.call_id.clone(),
                    kind: "tool_call".into(),
                    args_hash: hash_json(&request.arguments),
                    result_hash: None,
                    decision: "error".into(),
                    tool: Some(request.tool.clone()),
                    intent: Some(Self::intent_label(request.intent)),
                    path: Self::path_from_args(&request.arguments),
                    tenant: request.tenant.clone(),
                    detail: Some(e.to_string()),
                    exit_code: Some(1),
                    output_bytes: None,
                    duration_ms: Some(duration_ms),
                    timed_out: None,
                    resolved_command: None,
                    execution_backend: None,
                    policy_digest: None,
                    selected_backend: None,
                })
                .await;
                let task_result = TaskResult {
                    call_id: request.call_id.clone(),
                    status: TaskStatus::Failed,
                    summary: Some(e.to_string()),
                    outputs: vec![],
                    local_audit_refs: vec![],
                    steps_n: None,
                };
                self.finish_delegate(task_result).await
            }
        }
    }

    async fn finish_delegate(&self, result: TaskResult) -> anyhow::Result<()> {
        let val = serde_json::to_value(&result)?;
        self.processed_calls
            .lock()
            .await
            .responses
            .insert(result.call_id.clone(), val);
        self.send_payload(
            EnvelopePayload::TaskResult(result),
            ulid::Ulid::new().to_string(),
        )
        .await
    }

    async fn execute_tool_call(self: Arc<Self>, request: ToolCallRequest) -> anyhow::Result<()> {
        let allowed = if let Some(p) = &self.hosts.policy {
            p.allowed_tools().await?
        } else {
            vec!["*".into()]
        };

        if let Err(code) = check_tool_allowed(&request.tool, &allowed) {
            self.device_audit(AuditRecord {
                call_id: request.call_id.clone(),
                kind: "allowlist_rejected".into(),
                args_hash: hash_json(&request.arguments),
                result_hash: None,
                decision: "rejected".into(),
                tool: Some(request.tool.clone()),
                intent: Some(Self::intent_label(request.intent)),
                path: Self::path_from_args(&request.arguments),
                tenant: request.tenant.clone(),
                detail: Some("tool not in allowlist".into()),
                exit_code: None,
                output_bytes: None,
                duration_ms: None,
                timed_out: None,
                resolved_command: None,
                execution_backend: None,
                policy_digest: None,
                selected_backend: None,
            })
            .await;
            self.maybe_task_deny(&request, false, TaskStatus::Denied, "tool not in allowlist")
                .await?;
            return self
                .reply_tool_error(&request.call_id, code, "tool not in allowlist")
                .await;
        }

        let tools = self.hosts.tools.list_tools().await?;
        let Some(descriptor) = tools.iter().find(|t| t.name == request.tool) else {
            self.device_audit(AuditRecord {
                call_id: request.call_id.clone(),
                kind: "unknown_tool".into(),
                args_hash: hash_json(&request.arguments),
                result_hash: None,
                decision: "rejected".into(),
                tool: Some(request.tool.clone()),
                intent: Some(Self::intent_label(request.intent)),
                path: Self::path_from_args(&request.arguments),
                tenant: request.tenant.clone(),
                detail: None,
                exit_code: None,
                output_bytes: None,
                duration_ms: None,
                timed_out: None,
                resolved_command: None,
                execution_backend: None,
                policy_digest: None,
                selected_backend: None,
            })
            .await;
            self.maybe_task_deny(&request, false, TaskStatus::Failed, "unknown tool")
                .await?;
            return self
                .reply_tool_error(&request.call_id, ErrorCode::OutOfAllowlist, "unknown tool")
                .await;
        };

        let effective_intent = match enforce_declared_intent(descriptor.intent, request.intent) {
            Ok(i) => i,
            Err(code) => {
                self.device_audit(AuditRecord {
                    call_id: request.call_id.clone(),
                    kind: "intent_mismatch".into(),
                    args_hash: hash_json(&request.arguments),
                    result_hash: None,
                    decision: "rejected".into(),
                    tool: Some(request.tool.clone()),
                    intent: Some(Self::intent_label(request.intent)),
                    path: Self::path_from_args(&request.arguments),
                    tenant: request.tenant.clone(),
                    detail: Some(format!("declared {:?}", descriptor.intent)),
                    exit_code: None,
                    output_bytes: None,
                    duration_ms: None,
                    timed_out: None,
                    resolved_command: None,
                    execution_backend: None,
                    policy_digest: None,
                    selected_backend: None,
                })
                .await;
                self.maybe_task_deny(
                    &request,
                    descriptor.long_running,
                    TaskStatus::Denied,
                    "caller intent does not match tool declaration",
                )
                .await?;
                return self
                    .reply_tool_error(
                        &request.call_id,
                        code,
                        "caller intent does not match tool declaration",
                    )
                    .await;
            }
        };

        let long_running = descriptor.long_running;
        let request = ToolCallRequest {
            intent: effective_intent,
            ..request
        };

        if !self.hosts.approval.permits_intent(request.intent) {
            let mut audit =
                AuditRecord::decision(&request.call_id, "local_policy_denied", "rejected");
            audit.args_hash = hash_json(&request.arguments);
            audit.tool = Some(request.tool.clone());
            audit.intent = Some(Self::intent_label(request.intent));
            self.device_audit(audit).await;
            self.maybe_task_deny(
                &request,
                long_running,
                TaskStatus::Denied,
                "local policy denied",
            )
            .await?;
            return self
                .reply_tool_error(
                    &request.call_id,
                    ErrorCode::ApprovalDenied,
                    "local policy denied",
                )
                .await;
        }

        let gateway_deadline_cap = now_ms() + 30_000;
        let approval_deadline = request
            .deadline_unix_ms
            .unwrap_or(gateway_deadline_cap)
            .min(gateway_deadline_cap);

        let default_hint = request
            .arguments
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("<none>");
        let resolved = self
            .hosts
            .approval_detail
            .as_ref()
            .and_then(|d| d.resolved_invocation(&request));
        let summary = self
            .hosts
            .approval_detail
            .as_ref()
            .and_then(|d| d.approval_summary(&request))
            .unwrap_or_else(|| {
                if let Some(cmd) = &resolved {
                    format!("tool={} {}", request.tool, cmd)
                } else {
                    format!(
                        "tool={} caller=call:{} target={}",
                        request.tool, request.call_id, default_hint
                    )
                }
            });
        if destructive_always_confirm(request.intent) {
            let decision = self
                .hosts
                .approval
                .request(
                    &request.call_id,
                    &format!("destructive {summary}"),
                    request.intent,
                    approval_deadline,
                )
                .await;
            if decision != ApprovalDecision::Approved {
                self.device_audit(AuditRecord {
                    call_id: request.call_id.clone(),
                    kind: "approval_denied".into(),
                    args_hash: hash_json(&request.arguments),
                    result_hash: None,
                    decision: "rejected".into(),
                    tool: Some(request.tool.clone()),
                    intent: Some(Self::intent_label(request.intent)),
                    path: Self::path_from_args(&request.arguments),
                    tenant: request.tenant.clone(),
                    detail: Some(summary.clone()),
                    exit_code: None,
                    output_bytes: None,
                    duration_ms: None,
                    timed_out: None,
                    resolved_command: resolved.clone(),
                    execution_backend: None,
                    policy_digest: None,
                    selected_backend: None,
                })
                .await;
                self.maybe_task_deny(
                    &request,
                    long_running,
                    TaskStatus::Denied,
                    "destructive call not confirmed on device",
                )
                .await?;
                return self
                    .reply_tool_error(
                        &request.call_id,
                        ErrorCode::DestructiveRequiresConfirm,
                        "destructive call not confirmed on device",
                    )
                    .await;
            }
        } else if intent_requires_approval(request.intent) {
            let decision = self
                .hosts
                .approval
                .request(
                    &request.call_id,
                    &format!("write {summary}"),
                    request.intent,
                    approval_deadline,
                )
                .await;
            match decision {
                ApprovalDecision::Approved => {}
                ApprovalDecision::Denied => {
                    self.device_audit(AuditRecord {
                        call_id: request.call_id.clone(),
                        kind: "approval_denied".into(),
                        args_hash: hash_json(&request.arguments),
                        result_hash: None,
                        decision: "rejected".into(),
                        tool: Some(request.tool.clone()),
                        intent: Some(Self::intent_label(request.intent)),
                        path: Self::path_from_args(&request.arguments),
                        tenant: request.tenant.clone(),
                        detail: Some(summary.clone()),
                        exit_code: None,
                        output_bytes: None,
                        duration_ms: None,
                        timed_out: None,
                        resolved_command: resolved.clone(),
                        execution_backend: None,
                        policy_digest: None,
                        selected_backend: None,
                    })
                    .await;
                    self.maybe_task_deny(&request, long_running, TaskStatus::Denied, "denied")
                        .await?;
                    return self
                        .reply_tool_error(&request.call_id, ErrorCode::ApprovalDenied, "denied")
                        .await;
                }
                ApprovalDecision::TimedOut => {
                    self.device_audit(AuditRecord {
                        call_id: request.call_id.clone(),
                        kind: "approval_timeout".into(),
                        args_hash: hash_json(&request.arguments),
                        result_hash: None,
                        decision: "timed_out".into(),
                        tool: Some(request.tool.clone()),
                        intent: Some(Self::intent_label(request.intent)),
                        path: Self::path_from_args(&request.arguments),
                        tenant: request.tenant.clone(),
                        detail: Some(summary.clone()),
                        exit_code: None,
                        output_bytes: None,
                        duration_ms: None,
                        timed_out: None,
                        resolved_command: resolved.clone(),
                        execution_backend: None,
                        policy_digest: None,
                        selected_backend: None,
                    })
                    .await;
                    self.maybe_task_deny(&request, long_running, TaskStatus::TimedOut, "timed out")
                        .await?;
                    return self
                        .reply_tool_error(&request.call_id, ErrorCode::TimedOut, "timed out")
                        .await;
                }
            }
        }

        if long_running {
            let accepted = TaskAccepted {
                call_id: request.call_id.clone(),
                status: "accepted".into(),
            };
            let accepted_val = serde_json::to_value(&accepted)?;
            {
                self.processed_calls
                    .lock()
                    .await
                    .responses
                    .insert(request.call_id.clone(), accepted_val.clone());
            }
            self.reply_tool_result(&request.call_id, accepted_val)
                .await?;
            let (cancel_rx, finished) = self.register_task_cancel(&request.call_id).await;
            let req = request.clone();
            let cid = request.call_id.clone();
            let finished = finished.clone();
            let this = self.clone();
            tokio::spawn(async move {
                let _ = Agent::run_long_running_tool(this.clone(), req, cancel_rx).await;
                this.finish_task_cancel(&cid, &finished).await;
            });
            return Ok(());
        }

        let (cancel_rx, finished) = self.register_task_cancel(&request.call_id).await;
        let result = self.hosts.tools.call_tool(&request, cancel_rx).await;
        self.finish_task_cancel(&request.call_id, &finished).await;

        let response = match result {
            Ok(mut val) => {
                let exec_meta = Self::strip_exec_meta(&mut val);
                let rh = hash_json(&val);
                let mut failed = false;
                let mut failure = String::new();
                let was_timeout = exec_meta.as_ref().and_then(|m| m.timed_out) == Some(true);
                if let Some(m) = &exec_meta {
                    if was_timeout {
                        failed = true;
                        failure = "timed_out".into();
                    } else if m.exit_code.map(|c| c != 0).unwrap_or(false) {
                        failed = true;
                        failure = format!("exit_code={}", m.exit_code.unwrap_or(-1));
                    }
                }
                let mut audit = AuditRecord {
                    call_id: request.call_id.clone(),
                    kind: "tool_call".into(),
                    args_hash: hash_json(&request.arguments),
                    result_hash: Some(rh),
                    decision: if failed { "error".into() } else { "ok".into() },
                    tool: Some(request.tool.clone()),
                    intent: Some(Self::intent_label(request.intent)),
                    path: Self::path_from_args(&request.arguments),
                    tenant: request.tenant.clone(),
                    detail: resolved.clone(),
                    exit_code: None,
                    output_bytes: None,
                    duration_ms: None,
                    timed_out: None,
                    resolved_command: resolved,
                    execution_backend: None,
                    policy_digest: None,
                    selected_backend: None,
                };
                if let Some(m) = exec_meta {
                    audit.exit_code = m.exit_code;
                    audit.output_bytes = m.output_bytes;
                    audit.duration_ms = m.duration_ms;
                    audit.timed_out = m.timed_out;
                    if m.resolved_command.is_some() {
                        audit.resolved_command = m.resolved_command;
                    }
                    audit.execution_backend = m.execution_backend;
                    audit.policy_digest = m.policy_digest;
                    audit.selected_backend = m.selected_backend;
                }
                self.device_audit(audit).await;
                if failed {
                    let code = if was_timeout {
                        ErrorCode::TimedOut
                    } else {
                        ErrorCode::Internal
                    };
                    json!({
                        "call_id": request.call_id,
                        "ok": false,
                        "error_code": code.as_str(),
                        "error": failure,
                        "result": val,
                    })
                } else {
                    json!({
                        "call_id": request.call_id,
                        "ok": true,
                        "result": val,
                    })
                }
            }
            Err(e) => {
                let msg = e.to_string();
                let kind = if msg.contains("path escapes") || msg.contains("path escape") {
                    "path_escape_rejected"
                } else if msg.contains("symlink") {
                    "symlink_rejected"
                } else if msg.contains("hardlink") {
                    "hardlink_rejected"
                } else if msg.contains("refusing to delete sandbox root")
                    || msg.contains("refusing to delete root")
                    || msg.contains("sandbox root")
                {
                    "root_delete_rejected"
                } else {
                    "tool_call_error"
                };
                self.device_audit(AuditRecord {
                    call_id: request.call_id.clone(),
                    kind: kind.into(),
                    args_hash: hash_json(&request.arguments),
                    result_hash: None,
                    decision: "error".into(),
                    tool: Some(request.tool.clone()),
                    intent: Some(Self::intent_label(request.intent)),
                    path: Self::path_from_args(&request.arguments),
                    tenant: request.tenant.clone(),
                    detail: Some(msg.clone()),
                    exit_code: None,
                    output_bytes: None,
                    duration_ms: None,
                    timed_out: None,
                    resolved_command: None,
                    execution_backend: None,
                    policy_digest: None,
                    selected_backend: None,
                })
                .await;
                json!({
                    "call_id": request.call_id,
                    "ok": false,
                    "error_message": msg,
                })
            }
        };

        self.processed_calls
            .lock()
            .await
            .responses
            .insert(request.call_id.clone(), response.clone());
        self.reply_tool_result(&request.call_id, response).await
    }

    async fn reply_tool_result(&self, call_id: &str, result: Value) -> anyhow::Result<()> {
        let frame = McpFrame {
            jsonrpc: "2.0".into(),
            id: Some(json!(call_id)),
            method: None,
            params: None,
            result: Some(result),
            error: None,
        };
        self.send_payload(EnvelopePayload::Mcp(frame), call_id.to_string())
            .await
    }

    async fn reply_tool_error(
        &self,
        call_id: &str,
        code: ErrorCode,
        message: &str,
    ) -> anyhow::Result<()> {
        let body = json!({
            "call_id": call_id,
            "ok": false,
            "error_code": code.as_str(),
            "error_message": message,
        });
        self.processed_calls
            .lock()
            .await
            .responses
            .insert(call_id.to_string(), body.clone());
        self.reply_tool_result(call_id, body).await
    }
}
