//! Device-side FinTether library for building daemons and embedders (host-pluggable, no FinDesk deps).

pub mod access;
pub mod agent;
pub mod allowlist;
pub mod audit;
pub mod hosts;
pub mod policy;
pub mod reconnect;
#[cfg(feature = "wss")]
pub mod spki;
#[cfg(feature = "wss")]
pub mod tls_client;
pub mod transport;
#[cfg(windows)]
pub mod win_job;

pub use agent::{Agent, AgentConfig, AgentHandle, AgentHosts};
pub use hosts::{
    ApprovalDecision, ApprovalUi, AuditRecord, AuditSink, BotRunner, BotTask, DelegateCatalog,
    KeyStore, PolicySource, ToolProvider,
};
pub use reconnect::{
    connection_count_path, duplicate_session_retry_window, load_connection_count,
    run_with_reconnect, save_connection_count, DuplicateSessionExhausted,
};
pub use transport::{KeyCopiedDisconnect, PeerClose, Transport};

pub mod pairing_state;
