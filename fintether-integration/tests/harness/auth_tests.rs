use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use fintether_agent::hosts::KeyStore;
use fintether_protocol::auth::{hello_proof_signable_bytes, DeviceAuthProof};
use fintether_protocol::envelope::{now_ms, Envelope, EnvelopePayload, PROTOCOL_VERSION};
use fintether_protocol::hello::DeviceHello;
use fintether_protocol::keys::device_id_from_public;
use fintether_testkit::{EchoToolProvider, FileKeyStore};
use futures::{SinkExt, StreamExt};
use rand::rngs::OsRng;
use tokio_tungstenite::connect_async;

use crate::harness::TestEnv;

async fn ws_url(env: &TestEnv) -> String {
    format!("ws://{}", env.ws_addr)
}

#[tokio::test(flavor = "multi_thread")]
async fn token_without_enrolled_key_rejected() -> anyhow::Result<()> {
    let env = TestEnv::start().await?;
    let wrong_key = FileKeyStore::generate(env.tempdir.path())?;

    let url = ws_url(&env).await;
    let (mut ws, _) = connect_async(&url).await?;

    let hello = DeviceHello {
        v: PROTOCOL_VERSION,
        device_id: device_id_from_public(&wrong_key.public_key()),
        public_key: hex::encode(wrong_key.public_key().as_bytes()),
        connection_count: 1,
        token: env.device_token.clone(),
        tools: EchoToolProvider::sample_read_tools().tools,
        policy_version: None,
        paused_request_ids: vec![],
        workspace_roots: None,
        display_name: None,
    };
    let env_out = Envelope {
        v: PROTOCOL_VERSION,
        device_id: hello.device_id.clone(),
        seq: 1,
        ts_unix_ms: now_ms(),
        call_id: ulid::Ulid::new().to_string(),
        sig: None,
        payload: EnvelopePayload::Hello(hello),
    };
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&env_out)?,
    ))
    .await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(env.list_online().await?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_auth_signature_rejected() -> anyhow::Result<()> {
    let env = TestEnv::start().await?;
    let url = ws_url(&env).await;
    let (mut ws, _) = connect_async(&url).await?;

    let hello = DeviceHello {
        v: PROTOCOL_VERSION,
        device_id: env.device_id.clone(),
        public_key: hex::encode(env.device_key.public_key().as_bytes()),
        connection_count: 1,
        token: env.device_token.clone(),
        tools: vec![],
        policy_version: None,
        paused_request_ids: vec![],
        workspace_roots: None,
        display_name: None,
    };
    let env_out = Envelope {
        v: PROTOCOL_VERSION,
        device_id: hello.device_id.clone(),
        seq: 1,
        ts_unix_ms: now_ms(),
        call_id: ulid::Ulid::new().to_string(),
        sig: None,
        payload: EnvelopePayload::Hello(hello),
    };
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&env_out)?,
    ))
    .await?;

    let challenge = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let msg = ws.next().await.transpose()?;
            let Some(tokio_tungstenite::tungstenite::Message::Text(t)) = msg else {
                continue;
            };
            let env: Envelope = serde_json::from_str(&t)?;
            if let EnvelopePayload::AuthChallenge(c) = env.payload {
                return Ok::<_, anyhow::Error>(c);
            }
        }
    })
    .await??;

    let proof = DeviceAuthProof {
        v: PROTOCOL_VERSION,
        device_id: challenge.device_id,
        nonce: challenge.nonce,
        connection_count: challenge.connection_count,
        ts_unix_ms: now_ms(),
        signature: B64.encode([0u8; 64]),
    };
    let proof_env = Envelope {
        v: PROTOCOL_VERSION,
        device_id: proof.device_id.clone(),
        seq: 2,
        ts_unix_ms: now_ms(),
        call_id: ulid::Ulid::new().to_string(),
        sig: None,
        payload: EnvelopePayload::AuthProof(proof),
    };
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&proof_env)?,
    ))
    .await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!env.list_online().await?.contains(&env.device_id));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn replayed_auth_nonce_rejected() -> anyhow::Result<()> {
    let env = TestEnv::start().await?;
    let url = ws_url(&env).await;
    let (mut ws, _) = connect_async(&url).await?;

    let hello = DeviceHello {
        v: PROTOCOL_VERSION,
        device_id: env.device_id.clone(),
        public_key: hex::encode(env.device_key.public_key().as_bytes()),
        connection_count: 1,
        token: env.device_token.clone(),
        tools: vec![],
        policy_version: None,
        paused_request_ids: vec![],
        workspace_roots: None,
        display_name: None,
    };
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&Envelope {
            v: PROTOCOL_VERSION,
            device_id: hello.device_id.clone(),
            seq: 1,
            ts_unix_ms: now_ms(),
            call_id: ulid::Ulid::new().to_string(),
            sig: None,
            payload: EnvelopePayload::Hello(hello),
        })?,
    ))
    .await?;

    let challenge = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let msg = ws.next().await.transpose()?;
            let Some(tokio_tungstenite::tungstenite::Message::Text(t)) = msg else {
                continue;
            };
            let env: Envelope = serde_json::from_str(&t)?;
            if let EnvelopePayload::AuthChallenge(c) = env.payload {
                return Ok::<_, anyhow::Error>(c);
            }
        }
    })
    .await??;

    let ts = now_ms();
    let bytes = hello_proof_signable_bytes(
        &challenge.nonce,
        &challenge.device_id,
        challenge.connection_count,
        ts,
    );
    let sig = env.device_key.signing.sign(&bytes);
    let proof = DeviceAuthProof {
        v: PROTOCOL_VERSION,
        device_id: challenge.device_id.clone(),
        nonce: challenge.nonce.clone(),
        connection_count: challenge.connection_count,
        ts_unix_ms: ts,
        signature: B64.encode(sig.to_bytes()),
    };
    let proof_json = serde_json::to_string(&Envelope {
        v: PROTOCOL_VERSION,
        device_id: proof.device_id.clone(),
        seq: 2,
        ts_unix_ms: now_ms(),
        call_id: ulid::Ulid::new().to_string(),
        sig: None,
        payload: EnvelopePayload::AuthProof(proof.clone()),
    })?;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        proof_json.clone(),
    ))
    .await?;
    tokio::time::sleep(Duration::from_millis(400)).await;

    ws.send(tokio_tungstenite::tungstenite::Message::Text(proof_json))
        .await?;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let online = env.list_online().await?;
    assert_eq!(online.iter().filter(|d| **d == env.device_id).count(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_auth_nonce_rejected() -> anyhow::Result<()> {
    let env = TestEnv::start().await?;
    let url = ws_url(&env).await;
    let (mut ws, _) = connect_async(&url).await?;

    let proof = DeviceAuthProof {
        v: PROTOCOL_VERSION,
        device_id: env.device_id.clone(),
        nonce: "stale-nonce-not-issued".into(),
        connection_count: 1,
        ts_unix_ms: now_ms(),
        signature: B64.encode(SigningKey::generate(&mut OsRng).sign(b"x").to_bytes()),
    };
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&Envelope {
            v: PROTOCOL_VERSION,
            device_id: proof.device_id.clone(),
            seq: 1,
            ts_unix_ms: now_ms(),
            call_id: ulid::Ulid::new().to_string(),
            sig: None,
            payload: EnvelopePayload::AuthProof(proof),
        })?,
    ))
    .await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(env.list_online().await?.is_empty());
    Ok(())
}
