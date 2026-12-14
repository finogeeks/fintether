//! Protected owner grant management. No agent or bearer authority is accepted.
use super::pairing::{json_response, OwnerGuard};
use super::*;
use crate::pairing_store::{CreateGrant, OwnerSignatureInput};
use serde::Deserialize;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    grant_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGrantBody {
    client_id: String,
    device_ids: Vec<String>,
    scope: Vec<String>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    args_digest: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    grant_signature: Option<String>,
    #[serde(default)]
    signer_id: Option<String>,
}

fn owner_signature(body: &CreateGrantBody) -> Result<Option<OwnerSignatureInput>, StatusCode> {
    let fields = [
        body.request_id.is_some(),
        body.args_digest.is_some(),
        body.expires_at.is_some(),
        body.nonce.is_some(),
        body.grant_signature.is_some(),
        body.signer_id.is_some(),
    ];
    if fields.iter().all(|present| !present) {
        return Ok(None);
    }
    if fields.iter().any(|present| !present) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Some(OwnerSignatureInput {
        request_id: body.request_id.clone().unwrap_or_default(),
        args_digest: body.args_digest.clone().unwrap_or_default(),
        expires_at: body.expires_at.unwrap_or_default(),
        nonce: body.nonce.clone().unwrap_or_default(),
        grant_signature: body.grant_signature.clone().unwrap_or_default(),
        signer_id: body.signer_id.clone().unwrap_or_default(),
    }))
}
impl OwnerApp {
    pub(super) async fn grant_route(
        &self,
        req: Request<String>,
        id: String,
    ) -> Result<Response<String>, StatusCode> {
        let guard = |csrf, fresh| {
            Some(OwnerGuard {
                id: id.clone(),
                csrf,
                fresh,
            })
        };
        match (req.method().as_str(), req.uri().path()) {
            ("GET", "/v1/grants") => {
                let grants = self
                    .pairing_work(guard(None, false), |store, owner, _| {
                        store.list_grants(&owner)
                    })
                    .await?;
                json_response(&grants)
            }
            ("GET", "/owner/grants") => {
                let (devices, grants) = self
                    .pairing_work(guard(None, false), |store, owner, _| {
                        Ok((store.list(&owner)?, store.list_grants(&owner)?))
                    })
                    .await?;
                let session = self
                    .state
                    .lock()
                    .sessions
                    .get(&id, self.clock.now())
                    .ok_or(StatusCode::UNAUTHORIZED)?;
                let mut body=format!("<h1>Agent grants</h1><p>Client identifiers below are not identity guarantees. Grants require separate MCP authorization and current device/policy checks; a grant is not a credential. Device policy and the execution backend determine effective execution access. Managed provisioning uses environment:read and environment:prepare; environment:prepare includes dependency verification that can execute third-party code. Dynamic code requires workspace:read/write/execute permissions and separate local owner consent for the exact workspace, environments and expiry. Consent permits changing task code under the daemon OS account permissions.</p><p>{}</p><p>One paired device per grant; no wildcard scope. A grant created here is signed with the owner key and expires within 24 hours. Disabling a default persists across restart and automatic bootstrap cannot re-enable it. Explicit re-enable requires fresh owner confirmation and device proof.</p><form id=\"owner-grant-create\" method=\"get\" action=\"#owner-grant-create\" data-csrf=\"{}\"><p>Owner signing key: <span id=\"owner-grant-signer-id\"></span></p><p>Public key: <code id=\"owner-grant-public-key\"></code></p><p>Enroll this key on the device with <code>fintetherd enroll-owner-grant-key</code> and type enroll there. A password does not replace the signature.</p><label>Unverified client ID (HTTPS metadata URL) <input name=\"client_id\" type=\"url\" maxlength=\"2048\" required></label><label>Device <select name=\"device_id\" required>",escape(fintether_protocol::TOOL_ARGUMENTS_ARE_PLAINTEXT),escape(&session.csrf));
                for device in devices {
                    body.push_str(&format!(
                        "<option value=\"{}\">{} · {}</option>",
                        escape(&device.device_id),
                        escape(&device.display_name),
                        escape(&device.device_id)
                    ));
                }
                body.push_str(&format!("</select></label><label>Explicit tool names (space separated) <input name=\"scope\" maxlength=\"2048\" required></label><label>Expires <select id=\"owner-grant-expiry\"><option value=\"3600000\">1 hour</option><option value=\"86400000\">24 hours</option></select></label><button type=\"button\" id=\"owner-grant-create-submit\">Confirm this client and device grant</button> <button type=\"button\" id=\"owner-grant-replace\">Replace signing key</button><p id=\"owner-grant-status\"></p></form><script src=\"{GRANT_SIGNER_SCRIPT}\"></script><ul>", GRANT_SIGNER_SCRIPT = GRANT_SIGNER_SCRIPT));
                for grant in grants {
                    let host = url::Url::parse(&grant.client_id)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .unwrap_or_default();
                    body.push_str(&format!(
                        "<li><strong>Unverified: {}</strong> · {} · {} · {} · {} · {}",
                        escape(&host),
                        escape(&grant.client_id),
                        escape(&grant.device_ids.join(", ")),
                        escape(&grant.scope.join(", ")),
                        escape(grant.grant_kind),
                        if grant.revoked_at.is_some() {
                            "revoked"
                        } else if grant.expires_at.is_some() {
                            "signed grant"
                        } else {
                            "active intent (not a credential)"
                        }
                    ));
                    if let Some(expires) = grant.expires_at {
                        body.push_str(&format!(" · expires {expires}"));
                    }
                    if grant.revoked_at.is_none() {
                        body.push_str(&format!("<form method=\"post\" action=\"/v1/grants/revoke\">{}{}<button type=\"submit\">Revoke this grant</button></form>",hidden("csrf",&session.csrf),hidden("grant_id",&grant.grant_id)));
                    }
                    if grant.revoked_at.is_some() && grant.grant_kind == "current_device_default" {
                        body.push_str("<p>This machine's default is disabled. Request a fresh device proof in your trusted owner app to review an explicit re-enable. Opening a link never restores permission.</p>");
                        for path in
                            self.owner_default_reenable_links(&session, &id, &grant.grant_id)
                        {
                            body.push_str(&format!(
                                "<a href=\"{}\">Review re-enable for this machine</a>",
                                escape(&path)
                            ));
                        }
                    }
                    body.push_str("</li>");
                }
                body.push_str(
                    "</ul><a href=\"/owner\">Account</a> · <a href=\"/owner/devices\">Devices</a>",
                );
                Ok(html_with_script(200, &body))
            }
            ("POST", "/v1/grants") => {
                let (body, signed, csrf) =
                    if one_header(&req, "content-type") == Some("application/json") {
                        let parsed = serde_json::from_str::<CreateGrantBody>(req.body())
                            .map_err(|_| StatusCode::BAD_REQUEST)?;
                        let signed = owner_signature(&parsed)?;
                        (
                            CreateGrant {
                                client_id: parsed.client_id,
                                device_ids: parsed.device_ids,
                                scope: parsed.scope,
                            },
                            signed,
                            one_header(&req, "x-csrf-token")
                                .ok_or(StatusCode::FORBIDDEN)?
                                .to_string(),
                        )
                    } else {
                        let f = form(&req, &["csrf", "client_id", "device_id", "scope"])?;
                        (
                            CreateGrant {
                                client_id: f["client_id"].clone(),
                                device_ids: vec![f["device_id"].clone()],
                                scope: f["scope"].split_whitespace().map(str::to_owned).collect(),
                            },
                            None,
                            f["csrf"].clone(),
                        )
                    };
                let grant = self
                    .pairing_work(guard(Some(csrf), true), move |store, owner, now| {
                        store.create_grant_with_owner_signature(&owner, body, signed, now)
                    })
                    .await?;
                let mut response = json_response(&grant)?;
                *response.status_mut() = StatusCode::CREATED;
                Ok(response)
            }
            ("POST", "/v1/grants/revoke") => {
                let (grant_id, csrf) =
                    if one_header(&req, "content-type") == Some("application/json") {
                        (
                            serde_json::from_str::<Revoke>(req.body())
                                .map_err(|_| StatusCode::BAD_REQUEST)?
                                .grant_id,
                            one_header(&req, "x-csrf-token")
                                .ok_or(StatusCode::FORBIDDEN)?
                                .to_string(),
                        )
                    } else {
                        let f = form(&req, &["csrf", "grant_id"])?;
                        (f["grant_id"].clone(), f["csrf"].clone())
                    };
                let audit = self.owner_audit.clone();
                let grant = self
                    .pairing_work(guard(Some(csrf), true), move |store, owner, now| {
                        let grant = store.revoke_grant(&owner, &grant_id, now)?;
                        audit
                            .grant_revoke(&grant)
                            .map_err(|_| crate::pairing_store::PairingError::Storage)?;
                        Ok(grant)
                    })
                    .await?;
                json_response(&grant)
            }
            _ => Err(StatusCode::NOT_FOUND),
        }
    }
}
