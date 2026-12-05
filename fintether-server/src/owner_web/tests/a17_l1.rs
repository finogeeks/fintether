//! A-17: real owner, OAuth, and daemon traffic on private loopback TLS, with
//! both hosts in this test executable on one shared clock.

mod ac2_fuzz;
mod checkpoint;
mod lifecycle;
mod model_driver;
mod sync;
mod world;

use crate::pairing_cli::a17_support::StrictFixture;
use anyhow::{ensure, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, future::Future, path::Path, time::Duration};
use world::{expect, field, Submitted, World};

const FILE: &str = "approved.txt";

/// Runs `test` in a fresh world with a connected daemon and requires that no
/// daemon clock or trust read escaped the shared fixture.
async fn in_world<F, T>(observe: bool, test: F) -> Result<()>
where
    F: FnOnce(
        World,
        Option<tokio::sync::mpsc::UnboundedReceiver<crate::pairing_cli::a17_support::Checkpoint>>,
    ) -> T,
    T: Future<Output = Result<World>>,
{
    in_world_for(observe, Duration::from_secs(90), test).await
}

/// Same as [`in_world`], with an explicit real-time budget. One lifecycle test
/// polls for up to 120s after a partition heal, so 90s cannot cover that wait.
async fn in_world_for<F, T>(observe: bool, budget: Duration, test: F) -> Result<()>
where
    F: FnOnce(
        World,
        Option<tokio::sync::mpsc::UnboundedReceiver<crate::pairing_cli::a17_support::Checkpoint>>,
    ) -> T,
    T: Future<Output = Result<World>>,
{
    let strict = StrictFixture::install();
    let mut world = World::new().await?;
    let checkpoints = observe.then(|| world.observe_checkpoints());
    world.start_daemon().await?;
    let world = tokio::time::timeout(budget, test(world, checkpoints))
        .await
        .map_err(|_| anyhow::anyhow!("A-17 test exceeded its real-time budget"))??;
    world.shutdown().await?;
    ensure!(
        strict.escapes() == 0,
        "daemon read wall time or ambient trust outside the shared fixture"
    );
    Ok(())
}

fn random_content() -> String {
    format!("approved-{:032x}", rand::random::<u128>())
}

/// Owner HTTP approval detail returns the stored terminal payload; MCP `get_task`
/// adds gateway-only `target` / `data_provenance` on the device result body.
fn canonical_terminal_read_result(mcp_task: &Value) -> Value {
    let mut stored = mcp_task["result"].clone();
    if let Some(payload) = stored.get_mut("result").and_then(Value::as_object_mut) {
        payload.remove("target");
        payload.remove("data_provenance");
    }
    stored
}

#[tokio::test]
async fn signed_round_trip() -> Result<()> {
    in_world(false, |world, _| async move {
        let content = random_content();
        let pending = world.submit_write(FILE, &content).await?;
        let history = world.ledger();
        ensure!(!history.try_exists()?, "paused write opened the ledger");
        let before = world.task(&pending).await?;
        assert_eq!(before["state"], "pending_approval");
        assert_eq!(before["execution_available"], false);
        let detail = world.detail(&pending).await?;
        assert_eq!(detail["state"], "pending");
        assert_eq!(detail["needs"]["args_digest"], pending.digest);
        assert_eq!(detail["needs"]["call_id"], pending.call);

        let approval_ms = world.clock.advance(Duration::from_millis(12_345));
        let accepted: Value = expect(
            world.decide(&pending, "approve").await?,
            200,
            "approve exact write",
        )?
        .json()
        .await?;
        assert_eq!(accepted["request_id"], pending.request);
        assert_eq!(accepted["state"], "approved");
        assert_eq!(accepted["execution_available"], true);
        let terminal = world.task(&pending).await?;
        let detail = world.detail(&pending).await?;
        assert_eq!(terminal["state"], "succeeded");
        assert_eq!(terminal["execution_available"], true);
        assert_eq!(detail["state"], "succeeded");
        assert_eq!(detail["decided_at"], approval_ms / 1000 * 1000);
        assert_eq!(terminal["result"]["call_id"], pending.call);
        assert_eq!(detail["result"], canonical_terminal_read_result(&terminal));
        assert!(terminal["result"]["result"]["target"].is_object());
        assert_eq!(fs::read_to_string(&pending.file)?, content);

        // A second successful fs_write would overwrite this external sentinel.
        fs::write(&pending.file, "unchanged after duplicate owner submission")?;
        expect(
            world.decide(&pending, "approve").await?,
            409,
            "duplicate owner submission",
        )?;
        assert_eq!(
            fs::read_to_string(&pending.file)?,
            "unchanged after duplicate owner submission"
        );

        assert_executed_once(&world, &pending)?;
        verify_ledger(&history, field(&detail, "device_key")?, &[&pending])?;
        Ok(world)
    })
    .await
}

/// Exactly one correlated pending/approved gateway record, one daemon approval,
/// and one daemon tool call for `call`.
fn assert_executed_once(world: &World, call: &Submitted) -> Result<()> {
    let gateway = world.gateway_events()?;
    let daemon = world.daemon_events()?;
    for (log, kind, outcome_field, outcome) in [
        (&gateway, "approval", "state", "pending"),
        (&gateway, "approval", "state", "approved"),
        (&daemon, "approval_decision", "result", "approved"),
    ] {
        ensure!(
            correlated(log, kind, call)
                .filter(|e| e["payload"][outcome_field] == outcome)
                .count()
                == 1,
            "expected one correlated {kind} / {outcome} event"
        );
    }
    let calls: Vec<_> = daemon
        .iter()
        .filter(|e| e["kind"] == "tool_call" && e["payload"]["call_id"] == call.call)
        .collect();
    ensure!(calls.len() == 1, "expected one daemon tool call");
    ensure!(calls[0]["payload"]["args_digest"] == call.digest);
    ensure!(calls[0]["payload"]["tool"] == "fs_write");
    Ok(())
}

/// No daemon approval or tool call for `call`.
fn assert_not_executed(world: &World, call: &Submitted) -> Result<()> {
    let daemon = world.daemon_events()?;
    ensure!(
        correlated(&daemon, "approval_decision", call)
            .all(|e| e["payload"]["result"] != "approved"),
        "daemon approved a call that must not run"
    );
    ensure!(
        !daemon
            .iter()
            .any(|e| e["kind"] == "tool_call" && e["payload"]["call_id"] == call.call),
        "daemon ran a call that must not run"
    );
    ensure!(!call.file.try_exists()?, "refused call touched its file");
    Ok(())
}

fn correlated<'a>(
    log: &'a [Value],
    kind: &'a str,
    call: &'a Submitted,
) -> impl Iterator<Item = &'a Value> {
    log.iter().filter(move |e| {
        let p = &e["payload"];
        e["kind"] == kind
            && p["request_id"] == call.request
            && p["call_id"] == call.call
            && p["args_digest"] == call.digest
    })
}

/// The ledger holds exactly one started/finished pair per call, in order and
/// hash-chained, each claim bound to its device key, call, and request.
fn verify_ledger(path: &Path, device_key: &str, calls: &[&Submitted]) -> Result<()> {
    let ledger = fs::read_to_string(path)?;
    let mut lines = ledger.lines();
    ensure!(lines.next() == Some("fintether-execution-history-v1"));
    let entries = lines
        .map(serde_json::from_str)
        .collect::<serde_json::Result<Vec<Value>>>()?;
    ensure!(
        entries.len() == calls.len() * 2,
        "expected one execution claim and completion per call"
    );
    let mut prev = Value::from("genesis");
    for (pair, call) in entries.chunks(2).zip(calls) {
        let [start, finish] = pair else {
            unreachable!()
        };
        ensure!(start["v"] == 1 && start["kind"] == "started");
        ensure!(start["outcome"] == Value::Null);
        ensure!(start["prev"] == prev);
        ensure!(finish["v"] == 1 && finish["kind"] == "finished");
        ensure!(finish["outcome"] == true);
        ensure!(finish["claim"] == start["claim"]);
        ensure!(finish["prev"] == start["hash"]);
        for (key, domain, id) in [
            ("call", "execution-call-v1", &call.call),
            ("request", "execution-request-v1", &call.request),
        ] {
            let bytes = serde_json::to_vec(&(domain, (device_key, id)))?;
            ensure!(start["claim"][key] == hex::encode(Sha256::digest(bytes)));
        }
        prev = finish["hash"].clone();
    }
    Ok(())
}
