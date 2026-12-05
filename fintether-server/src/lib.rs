//! FinTether gateway server library (swappable Authority, presence, audit).

pub mod audit;
pub mod auth_flow;
pub mod authority;
pub mod device_names;
pub mod file_authority;
pub mod gateway;
pub mod http_auth;
pub mod http_limits;
pub mod jsonl_audit;
pub mod local_owner;
pub mod mcp;
pub mod mcp_auth;
pub mod mcp_server;
pub mod owner_web;
pub mod presence;
pub mod reload_watcher;
pub mod router;
pub mod security;
pub mod state;
pub mod tls;
pub mod traits;

pub mod operator_hooks;

pub use authority::DevAuthority;
pub use file_authority::FileAuthority;
pub use gateway::{Gateway, GatewayConfig};
pub use operator_hooks::{ConnectionRouter, OperatorHooks, OwnerNotificationAdapter, RateLimiter};
pub use presence::MemoryPresence;
pub use state::GatewayState;
pub use traits::{AuditSink, Authority, Notifier, PresenceStore};

pub mod pairing_store;

pub mod gateway_signer;

pub(crate) mod oauth_cimd;

#[cfg(unix)]
pub mod owner_recovery;

// A-17 compiles the paired daemon into the gateway's unit-test executable.
// Its internal `crate::` imports require these modules at the crate root.
// Their production callers live in the daemon's `main.rs`, which is not included.
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/approval_modes.rs"]
mod approval_modes;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/daemon_root_layout.rs"]
mod daemon_root_layout;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/declared_tools/mod.rs"]
mod declared_tools;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/finsafe/mod.rs"]
mod finsafe;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/governance.rs"]
mod governance;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/host_tools.rs"]
mod host_tools;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/owner_backend.rs"]
mod owner_backend;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    unexpected_cfgs,
    clippy::unnecessary_map_or,
    reason = "daemon entry points and daemon-only test features are absent here; \
              the daemon's lower MSRV predates `is_none_or`"
)]
#[path = "../../fintetherd/src/pairing_cli/mod.rs"]
mod pairing_cli;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/root_ids.rs"]
mod root_ids;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/safe_fs.rs"]
mod safe_fs;
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    unused_imports,
    reason = "daemon entry points are absent here"
)]
#[path = "../../fintetherd/src/workspace_root_label.rs"]
mod workspace_root_label;

#[cfg(all(test, unix))]
#[path = "../../fintetherd/src/environment_service/mod.rs"]
#[allow(dead_code)]
mod environment_service;
