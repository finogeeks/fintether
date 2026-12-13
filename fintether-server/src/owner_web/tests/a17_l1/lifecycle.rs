//! One focused check per lifecycle helper, before any randomized volume.

use super::{
    assert_executed_once, assert_not_executed, in_world, random_content, verify_ledger,
    world::{expect, field, Submitted, World, ALLOW_WRITES, DENY_WRITES},
};
use anyhow::{ensure, Context, Result};
use serde_json::json;
use std::{fs, time::Duration};

const APPROVAL_TTL_MS: i64 = 600_000;

/// Approves `call`, waits for its terminal state, and requires one execution.
async fn approve_and_run(world: &World, call: &Submitted, content: &str) -> Result<()> {
    expect(world.decide(call, "approve").await?, 200, "approve")?;
    let detail = world.settled(call, &["approved", "executing"]).await?;
    ensure!(detail["state"] == "succeeded", "approval ended {detail}");
    ensure!(fs::read_to_string(&call.file)? == content);
    assert_executed_once(world, call)
}

#[tokio::test]
async fn disconnect_keeps_the_paused_call_approvable() -> Result<()> {
    in_world(false, |world, _| async move {
        let content = random_content();
        let call = world.submit_write("disconnect.txt", &content).await?;
        world.disconnect().await?;
        let detail = world
            .settled_within(
                &call,
                &[
                    "approved",
                    "executing",
                    "cancelled",
                    "expired",
                    "denied",
                    "succeeded",
                ],
                Duration::from_secs(5),
            )
            .await?;
        assert_eq!(detail["state"], "pending", "{detail}");
        approve_and_run(&world, &call, &content).await?;
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn approval_during_partition_runs_once_after_heal() -> Result<()> {
    in_world(false, |world, _| async move {
        let content = random_content();
        let call = world.submit_write("partition.txt", &content).await?;
        world.partition().await?;
        let accepted: serde_json::Value = expect(
            world.decide(&call, "approve").await?,
            200,
            "approve while partitioned",
        )?
        .json()
        .await?;
        assert_eq!(accepted["state"], "approved");
        assert_eq!(accepted["execution_available"], false);
        ensure!(
            !call.file.try_exists()?,
            "partitioned approval touched the file"
        );
        world.heal().await?;
        let detail = world.settled(&call, &["approved", "executing"]).await?;
        assert_eq!(detail["state"], "succeeded", "{detail}");
        assert_eq!(fs::read_to_string(&call.file)?, content);
        assert_executed_once(&world, &call)?;
        verify_ledger(&world.ledger(), field(&detail, "device_key")?, &[&call])?;
        Ok(world)
    })
    .await
}

/// Gateway admission is fail-fast and shared with owner traffic. A full pool
/// while the session is idle must not end the session or the daemon.
#[tokio::test]
async fn busy_admission_does_not_end_the_device_session() -> Result<()> {
    in_world(false, |world, _| async move {
        let content = random_content();
        let call = world.submit_write("busy.txt", &content).await?;
        // The reconnect reports the paused call, which arms the pause tick.
        world.disconnect().await?;
        let before = world.session().context("daemon not connected")?;
        let held = world
            .app()
            .pairing_jobs
            .clone()
            .acquire_many_owned(2)
            .await?;
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        drop(held);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after = world
            .session()
            .context("busy pool ended the device session")?;
        ensure!(before.same_channel(&after), "busy pool forced a reconnect");
        approve_and_run(&world, &call, &content).await?;
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn daemon_restart_cancels_the_paused_call() -> Result<()> {
    in_world(false, |mut world, _| async move {
        let call = world.submit_write("restart.txt", &random_content()).await?;
        world.restart_daemon().await?;
        let detail = world.settled(&call, &["pending"]).await?;
        assert_eq!(detail["state"], "cancelled", "{detail}");
        assert_eq!(world.decide(&call, "approve").await?.status(), 410);
        assert_not_executed(&world, &call)?;
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn gateway_restart_keeps_the_pending_approval() -> Result<()> {
    in_world(false, |mut world, _| async move {
        let content = random_content();
        let call = world.submit_write("gateway.txt", &content).await?;
        world.restart_gateway().await?;
        assert_eq!(world.detail(&call).await?["state"], "pending");
        approve_and_run(&world, &call, &content).await?;
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn policy_reload_refuses_a_stale_approval() -> Result<()> {
    in_world(false, |world, _| async move {
        let call = world.submit_write("stale.txt", &random_content()).await?;
        world.set_policy(DENY_WRITES)?;
        // The device re-checks policy at execution time (§5.7).
        let accepted: serde_json::Value = expect(
            world.decide(&call, "approve").await?,
            200,
            "approve after policy reload",
        )?
        .json()
        .await?;
        assert_eq!(accepted["execution_available"], true);
        let detail = world.settled(&call, &["approved", "executing"]).await?;
        assert_eq!(detail["state"], "approval_stale", "{detail}");
        assert_eq!(detail["result"]["error_code"], "approval_stale");
        assert_eq!(
            world.task(&call).await?["result"]["error_code"],
            "approval_stale"
        );
        assert_not_executed(&world, &call)?;
        world.set_policy(ALLOW_WRITES)?;
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn execution_checkpoints_follow_claim_effect_finish() -> Result<()> {
    in_world(true, |world, checkpoints| async move {
        let mut checkpoints = checkpoints.context("checkpoints not observed")?;
        let content = random_content();
        let call = world.submit_write("ordered.txt", &content).await?;
        let decision = tokio::spawn(world.decide(&call, "approve"));
        let mut stages = Vec::new();
        while stages.last().map(String::as_str) != Some("after_finish") {
            let point = tokio::time::timeout(Duration::from_secs(20), checkpoints.recv())
                .await
                .context("no execution checkpoint")?
                .context("checkpoint stream ended")?;
            ensure!(point.call_id == call.call, "checkpoint for another call");
            match point.stage.as_str() {
                "before_claim" | "after_claim" => {
                    ensure!(!call.file.try_exists()?, "effect before {}", point.stage)
                }
                _ => ensure!(fs::read_to_string(&call.file)? == content),
            }
            stages.push(point.stage.clone());
            point.release();
        }
        assert_eq!(
            stages,
            [
                "before_claim",
                "after_claim",
                "after_effect",
                "after_finish"
            ]
        );
        assert_eq!(decision.await??.status(), 200);
        let detail = world.settled(&call, &["approved", "executing"]).await?;
        assert_eq!(detail["state"], "succeeded");
        assert_executed_once(&world, &call)?;
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn crash_before_claim_recovers_as_cancelled() -> Result<()> {
    in_world(true, |mut world, checkpoints| async move {
        let mut checkpoints = checkpoints.context("checkpoints not observed")?;
        let call = world.submit_write("refused.txt", &random_content()).await?;
        let decision = tokio::spawn(world.decide(&call, "approve"));
        let point = tokio::time::timeout(Duration::from_secs(60), checkpoints.recv())
            .await
            .context("no execution checkpoint")?
            .context("checkpoint stream ended")?;
        assert_eq!(point.stage, "before_claim");
        point.refuse();
        let error = world.daemon_failure().await?;
        ensure!(error
            .to_string()
            .contains("owner-mode secure connection refused"));
        let accepted: serde_json::Value = decision.await??.json().await?;
        assert_eq!(accepted["state"], "approved");
        assert_eq!(accepted["execution_available"], false);
        let detail = world
            .settled_within(
                &call,
                &["pending", "approved", "succeeded"],
                Duration::from_secs(30),
            )
            .await?;
        assert_eq!(detail["state"], "executing", "{detail}");
        // Restart recovery settles the unclaimed call without running it.
        world.start_daemon().await?;
        let detail = world
            .settled_within(
                &call,
                &["pending", "approved", "executing"],
                Duration::from_secs(30),
            )
            .await?;
        assert_eq!(detail["state"], "cancelled", "{detail}");
        assert_eq!(detail["result"]["error_code"], "cancelled");
        ensure!(!call.file.try_exists()?, "refused claim touched the file");
        ensure!(
            !world
                .daemon_events()?
                .iter()
                .any(|e| e["kind"] == "tool_call" && e["payload"]["call_id"] == call.call),
            "refused claim ran the tool"
        );
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn advancing_past_the_ttl_expires_the_approval() -> Result<()> {
    in_world(false, |world, _| async move {
        let call = world.submit_write("expired.txt", &random_content()).await?;
        // Gateway authority reads whole seconds.
        let now = world.clock.now_ms();
        world.clock.advance(Duration::from_millis(
            (call.expires_at - now + 1_000) as u64,
        ));
        let detail = world.settled(&call, &["pending"]).await?;
        assert_eq!(detail["state"], "expired", "{detail}");
        assert_eq!(world.decide(&call, "approve").await?.status(), 410);
        assert_not_executed(&world, &call)?;
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn subsecond_expired_pause_is_not_executed() -> Result<()> {
    in_world(false, |world, _| async move {
        let call = world
            .submit_write("subsecond.txt", &random_content())
            .await?;
        let submitted_at = call.expires_at - APPROVAL_TTL_MS;
        let offset = submitted_at % 1_000;
        world.clock.advance(Duration::from_millis(
            (APPROVAL_TTL_MS + 999 - offset).max(0) as u64,
        ));
        let approve = world.decide(&call, "approve").await?;
        let detail = world.settled(&call, &["pending"]).await?;
        ensure!(
            matches!(detail["state"].as_str(), Some("expired") | Some("denied")),
            "past-TTL approve must not execute: {detail}"
        );
        if approve.status() == 200 {
            ensure!(
                detail["state"] != "succeeded",
                "accepted decision past TTL must not run"
            );
        }
        assert_not_executed(&world, &call)?;
        Ok(world)
    })
    .await
}

#[tokio::test]
async fn reconnect_resumes_offline_approval() -> Result<()> {
    // The settle below is allowed 120s. The shared 90s world budget ends first.
    super::in_world_for(false, Duration::from_secs(180), |world, _| async move {
        let content_a = random_content();
        let call_a = world.submit_write("offline-a.txt", &content_a).await?;
        world
            .tool("cancel_task", json!({"request_id": call_a.request.clone()}))
            .await?;
        let detail = world.settled(&call_a, &["pending"]).await?;
        assert_eq!(detail["state"], "cancelled", "{detail}");

        let content_b = random_content();
        let call_b = world.submit_write("offline-b.txt", &content_b).await?;
        let content_c = random_content();
        let call_c = world.submit_write("offline-c.txt", &content_c).await?;

        world.partition().await?;
        let accepted: serde_json::Value = expect(
            world.decide(&call_c, "approve").await?,
            200,
            "approve while partitioned",
        )?
        .json()
        .await?;
        assert_eq!(accepted["state"], "approved");
        assert_eq!(accepted["execution_available"], false);
        ensure!(
            !call_c.file.try_exists()?,
            "partitioned approval wrote early"
        );

        world.heal().await?;
        assert_eq!(world.detail(&call_b).await?["state"], "pending");
        // A refused admission is retried for as long as the session lives.
        // The wait still covers a slow resume on a loaded runner.
        let detail = world
            .settled_within(
                &call_c,
                &["approved", "executing"],
                Duration::from_secs(120),
            )
            .await?;
        assert_eq!(detail["state"], "succeeded", "{detail}");
        assert_eq!(fs::read_to_string(&call_c.file)?, content_c);
        assert_executed_once(&world, &call_c)?;
        assert_not_executed(&world, &call_b)?;
        Ok(world)
    })
    .await
}

/// The resume pass shares the fail-fast admission pool with the live session.
/// A refusal must be tried again; one skip leaves the approval at "approved".
#[tokio::test]
async fn offline_approval_resumes_after_admission_was_refused() -> Result<()> {
    in_world(false, |world, _| async move {
        let content = random_content();
        let call = world.submit_write("busy-offline.txt", &content).await?;
        world.partition().await?;
        let accepted: serde_json::Value = expect(
            world.decide(&call, "approve").await?,
            200,
            "approve while partitioned",
        )?
        .json()
        .await?;
        assert_eq!(accepted["state"], "approved");
        assert_eq!(accepted["execution_available"], false);
        ensure!(!call.file.try_exists()?, "partitioned approval wrote early");
        crate::owner_web::signed_read::RESUME_ADMISSION_REFUSALS
            .store(8, std::sync::atomic::Ordering::Relaxed);
        let _reset = ClearResumeRefusals;
        world.heal().await?;
        let detail = world.settled(&call, &["approved", "executing"]).await?;
        assert_eq!(detail["state"], "succeeded", "{detail}");
        assert_eq!(fs::read_to_string(&call.file)?, content);
        assert_executed_once(&world, &call)?;
        Ok(world)
    })
    .await
}

struct ClearResumeRefusals;

impl Drop for ClearResumeRefusals {
    fn drop(&mut self) {
        crate::owner_web::signed_read::RESUME_ADMISSION_REFUSALS
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }
}
