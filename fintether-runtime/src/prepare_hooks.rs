//! Optional hooks so the daemon can route runtime preparation subprocesses externally.

use crate::catalog;
use async_trait::async_trait;
use std::path::Path;

/// External execution for runtime archive extraction and interpreter self-tests.
#[async_trait]
pub trait RuntimePrepareHooks: Send + Sync {
    async fn extract_archive(
        &self,
        archive: &Path,
        dest: &Path,
        package: &catalog::Package,
    ) -> anyhow::Result<()>;

    async fn run_self_test(&self, exe: &Path, package: &catalog::Package) -> anyhow::Result<()>;
}
