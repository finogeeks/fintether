//! Public-client OAuth HTTP seam. Unknown clients require vetted HTTPS CIMD;
//! metadata advertises measured CIMD/public-client support, not full Standard.
use super::pairing::{json_response, OwnerGuard};
use super::*;
use crate::pairing_store::{AuthorizeRequest, ClientRegistration, ConsentDecision, TokenRequest};
use std::collections::HashMap;

pub(crate) const CIMD_HTML_INVALID: &str =
    "<h1>Authorization refused</h1><p>This client metadata could not be validated.</p>";
pub(crate) const CIMD_HTML_UNAVAILABLE: &str = "<h1>Authorization temporarily unavailable</h1><p>Client metadata could not be retrieved. Try again later.</p>";

pub(crate) fn cimd_error_response(status: u16, body: &'static str) -> Response<String> {
    html(status, body)
}

pub(super) fn parse_authorize_query(
    query: &str,
) -> Result<(AuthorizeRequest, Option<String>), StatusCode> {
    let bytes = query.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(StatusCode::BAD_REQUEST);
            }
            let high = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let low = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or(StatusCode::BAD_REQUEST)?;
            decoded.push((high * 16 + low) as u8);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    std::str::from_utf8(&decoded).map_err(|_| StatusCode::BAD_REQUEST)?;
    const KNOWN: &[&str] = &[
        "response_type",
        "client_id",
        "redirect_uri",
        "resource",
        "scope",
        "code_challenge",
        "code_challenge_method",
        "state",
        "grant_id",
    ];
    let mut fields = HashMap::new();
    let mut unknown = 0usize;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "request" || key == "request_uri" {
            return Err(StatusCode::BAD_REQUEST);
        }
        if KNOWN.contains(&key.as_ref()) {
            if fields
                .insert(key.into_owned(), value.into_owned())
                .is_some()
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        } else {
            unknown += 1;
            if unknown > 32 {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
    }
    for required in [
        "response_type",
        "client_id",
        "redirect_uri",
        "resource",
        "scope",
        "code_challenge",
        "code_challenge_method",
        "state",
    ] {
        if !fields.contains_key(required) {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let grant_id = fields.remove("grant_id");
    let request: AuthorizeRequest =
        serde_json::from_value(serde_json::to_value(&fields).map_err(|_| StatusCode::BAD_REQUEST)?)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok((request, grant_id))
}
pub(super) fn is_path(p: &str) -> bool {
    matches!(
        p,
        "/oauth/authorize"
            | "/oauth/consent"
            | "/oauth/token"
            | "/v1/oauth/clients"
            | "/mcp"
            | "/.well-known/oauth-protected-resource"
            | "/.well-known/oauth-protected-resource/mcp"
            | "/.well-known/oauth-authorization-server"
    )
}
fn error(status: StatusCode, kind: &str) -> Response<String> {
    response(
        status,
        &serde_json::json!({"error":kind}).to_string(),
        "application/json",
    )
}
impl OwnerApp {
    pub(super) async fn oauth_route(
        &self,
        req: Request<String>,
        diag: &Diag,
    ) -> Result<Response<String>, StatusCode> {
        let path = req.uri().path();
        match (req.method().as_str(), path) {
            (
                "GET",
                "/.well-known/oauth-protected-resource"
                | "/.well-known/oauth-protected-resource/mcp",
            ) => json_response(
                &serde_json::json!({"resource":format!("{}/mcp",self.origin),"authorization_servers":[self.origin],"scopes_supported":["fintether.device","owner.enroll","owner.grants"],"bearer_methods_supported":["header"]}),
            ),
            ("GET", "/.well-known/oauth-authorization-server") => json_response(
                &serde_json::json!({"issuer":self.origin,"authorization_endpoint":format!("{}/oauth/authorize",self.origin),"token_endpoint":format!("{}/oauth/token",self.origin),"registration_endpoint":format!("{}/oauth/register",self.origin),"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"scopes_supported":["fintether.device"],"resource_indicators_supported":true,"authorization_response_iss_parameter_supported":true,"client_id_metadata_document_supported":true}),
            ),
            ("GET" | "POST", "/mcp") => {
                if req.method() == "POST" {
                    if let Some(token) =
                        one_header(&req, "authorization").and_then(|v| v.strip_prefix("Bearer "))
                    {
                        if let Some(reply) = self.standard_mcp_json(req.body(), token).await? {
                            return Ok(reply);
                        }
                    }
                }
                let token = one_header(&req, "authorization")
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .filter(|_| !req.headers().contains_key("cookie"));
                let result = if let Some(access) = token {
                    let access = access.to_string();
                    let audit = self.owner_audit.clone();
                    let devices = self.default_devices.clone();
                    let policy = self.daemon_policy.clone();
                    let key = self.signer.signing_key_id().to_string();
                    let method = if req.method() == "GET" { "get" } else { "post" };
                    self.pairing_work(None, move |store, owner, now| {
                        if let Some(binding) = store.default_access_binding(&access)? {
                            check_default_binding(
                                &owner,
                                &binding,
                                &devices.lock(),
                                &policy.lock(),
                                &key,
                            )?;
                        }
                        let context = store.authorize_mcp(&owner, &access, now)?;
                        let request_id = audit
                            .mcp(&context, method)
                            .map_err(|_| crate::pairing_store::PairingError::Storage)?;
                        Ok((context, request_id))
                    })
                    .await
                } else {
                    Err(StatusCode::UNAUTHORIZED)
                };
                match result {
                    Ok((context, request_id)) => {
                        let mut r = if req.method() == "POST" {
                            mcp_adapter::respond(
                                self,
                                context,
                                &req,
                                token.unwrap_or(""),
                                &request_id,
                            )
                            .await
                        } else {
                            error(StatusCode::SERVICE_UNAVAILABLE, "mcp_not_implemented")
                        };
                        r.headers_mut().insert(
                            "x-fintether-request-id",
                            request_id
                                .parse()
                                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                        );
                        Ok(r)
                    }
                    Err(StatusCode::SERVICE_UNAVAILABLE) => Err(StatusCode::SERVICE_UNAVAILABLE),
                    Err(_) => {
                        let mut r = error(StatusCode::UNAUTHORIZED, "invalid_token");
                        r.headers_mut().insert("www-authenticate",format!("Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",self.origin).parse().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?);
                        Ok(r)
                    }
                }
            }
            ("POST", "/oauth/token") => {
                if req.headers().contains_key("cookie") {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                let request = if let Ok(f) = form(
                    &req,
                    &[
                        "grant_type",
                        "client_id",
                        "resource",
                        "code",
                        "code_verifier",
                        "redirect_uri",
                    ],
                ) {
                    if f["grant_type"] != "authorization_code" {
                        return Ok(error(StatusCode::BAD_REQUEST, "unsupported_grant_type"));
                    }
                    TokenRequest::Code {
                        client_id: f["client_id"].clone(),
                        resource: f["resource"].clone(),
                        code: f["code"].clone(),
                        verifier: f["code_verifier"].clone(),
                        redirect_uri: f["redirect_uri"].clone(),
                    }
                } else if let Ok(f) = form(
                    &req,
                    &["grant_type", "client_id", "resource", "refresh_token"],
                ) {
                    if f["grant_type"] != "refresh_token" {
                        return Ok(error(StatusCode::BAD_REQUEST, "unsupported_grant_type"));
                    }
                    TokenRequest::Refresh {
                        client_id: f["client_id"].clone(),
                        resource: f["resource"].clone(),
                        refresh_token: f["refresh_token"].clone(),
                    }
                } else {
                    return Ok(error(StatusCode::BAD_REQUEST, "invalid_request"));
                };
                let owner_resource = match &request {
                    TokenRequest::Code { resource, .. }
                    | TokenRequest::Refresh { resource, .. } => {
                        resource == &format!("{}/v1", self.origin)
                    }
                };
                if owner_resource {
                    return self.owner_app_token(request);
                }
                if let Some(reply) = self.standard_token(&request)? {
                    return Ok(reply);
                }
                let devices = self.default_devices.clone();
                let policy = self.daemon_policy.clone();
                let key = self.signer.signing_key_id().to_string();
                let audit = self.owner_audit.clone();
                match self
                    .pairing_work(None, move |store, owner, now| {
                        if let Some(binding) = store.default_code_binding(&request)? {
                            check_default_binding(
                                &owner,
                                &binding,
                                &devices.lock(),
                                &policy.lock(),
                                &key,
                            )?;
                        }
                        let result = store.token_oauth(&owner, request, now);
                        if let Some(reuse) = store.take_refresh_reuse() {
                            audit
                                .refresh_token_reuse(
                                    &reuse.owner,
                                    &reuse.grant_id,
                                    &reuse.client_id,
                                )
                                .map_err(|_| crate::pairing_store::PairingError::Storage)?;
                        }
                        result
                    })
                    .await
                {
                    Ok(pair) => json_response(&pair),
                    Err(StatusCode::SERVICE_UNAVAILABLE) => Err(StatusCode::SERVICE_UNAVAILABLE),
                    Err(StatusCode::TOO_MANY_REQUESTS) => Ok(error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "temporarily_unavailable",
                    )),
                    Err(_) => Ok(error(StatusCode::BAD_REQUEST, "invalid_grant")),
                }
            }
            ("POST", "/v1/oauth/clients") => {
                let id = cookie_value(&req, OWNER_COOKIE)?.ok_or(StatusCode::UNAUTHORIZED)?;
                let csrf = one_header(&req, "x-csrf-token")
                    .ok_or(StatusCode::FORBIDDEN)?
                    .to_string();
                let registration: ClientRegistration =
                    serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
                self.pairing_work(
                    Some(OwnerGuard {
                        id,
                        csrf: Some(csrf),
                        fresh: true,
                    }),
                    move |store, owner, _| store.register_oauth_client(&owner, registration),
                )
                .await?;
                json_response(&serde_json::json!({"registered":true,"first_party":false}))
            }
            ("GET", "/oauth/authorize") => {
                let query = req.uri().query().unwrap_or("");
                if query.len() <= BODY_LIMIT {
                    if let Ok((request, broker_grant)) = parse_authorize_query(query) {
                        if broker_grant.is_none() {
                            let skip_standard = if let Some(id) = cookie_value(&req, OWNER_COOKIE)?
                            {
                                let session_live = self
                                    .state
                                    .lock()
                                    .sessions
                                    .get(&id, self.clock.now())
                                    .is_some();
                                if session_live {
                                    let lookup_id = request.client_id.clone();
                                    self.pairing_work(
                                        Some(OwnerGuard {
                                            id,
                                            csrf: None,
                                            fresh: false,
                                        }),
                                        move |store, owner, _| {
                                            store.has_registered_oauth_client(&owner, &lookup_id)
                                        },
                                    )
                                    .await?
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            if !skip_standard {
                                if let Some(redirect) =
                                    self.standard_mcp_authorize(&request).await?
                                {
                                    return Ok(redirect);
                                }
                            }
                        }
                    }
                }
                let id = cookie_value(&req, OWNER_COOKIE)?.ok_or(StatusCode::UNAUTHORIZED)?;
                let session = self
                    .state
                    .lock()
                    .sessions
                    .get(&id, self.clock.now())
                    .ok_or(StatusCode::UNAUTHORIZED)?;
                let query = req.uri().query().unwrap_or("");
                if query.len() > BODY_LIMIT {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let (request, broker_grant) = parse_authorize_query(query)?;
                if request.resource == format!("{}/v1", self.origin) {
                    if broker_grant.is_some() {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    return self.owner_app_authorize(&req, request);
                }
                if let Some(grant) = broker_grant {
                    return self.default_broker_authorize(id, grant, request).await;
                }
                let lookup_id = request.client_id.clone();
                let registered = self
                    .pairing_work(
                        Some(OwnerGuard {
                            id: id.clone(),
                            csrf: None,
                            fresh: false,
                        }),
                        move |store, owner, _| {
                            store.has_registered_oauth_client(&owner, &lookup_id)
                        },
                    )
                    .await?;
                let fetched = if registered {
                    None
                } else {
                    let resolved = self.cimd.resolve(&request.client_id).await;
                    let (outcome, source) = match &resolved {
                        Ok(c) => ("accepted", if c.cache_hit() { "cache" } else { "https" }),
                        Err(crate::oauth_cimd::CimdError::Invalid) => {
                            ("invalid_metadata", "attempt")
                        }
                        Err(crate::oauth_cimd::CimdError::ClientIdMismatch) => {
                            ("client_id_mismatch", "attempt")
                        }
                        Err(crate::oauth_cimd::CimdError::Network) => ("network_error", "attempt"),
                        Err(crate::oauth_cimd::CimdError::Limited) => ("limited", "attempt"),
                        Err(crate::oauth_cimd::CimdError::Timeout) => ("timeout", "attempt"),
                    };
                    let audit = self.owner_audit.clone();
                    let client_id = request.client_id.clone();
                    let audit_client = client_id.clone();
                    self.pairing_work(
                        Some(OwnerGuard {
                            id: id.clone(),
                            csrf: None,
                            fresh: false,
                        }),
                        move |_, owner, _| {
                            audit
                                .cimd(&owner, &audit_client, outcome, source)
                                .map_err(|_| crate::pairing_store::PairingError::Storage)
                        },
                    )
                    .await?;
                    match resolved {
                        Ok(client) => Some(client),
                        Err(crate::oauth_cimd::CimdError::ClientIdMismatch) => {
                            let session_owner = id.clone();
                            let lookup = client_id.clone();
                            let counts = self
                                .pairing_work(
                                    Some(OwnerGuard {
                                        id: session_owner.clone(),
                                        csrf: None,
                                        fresh: false,
                                    }),
                                    move |store, owner, now| {
                                        store.revoke_cimd_client_mismatch(&owner, &lookup, now)
                                    },
                                )
                                .await?;
                            let mismatch_audit = self.owner_audit.clone();
                            self.pairing_work(
                                Some(OwnerGuard {
                                    id: session_owner,
                                    csrf: None,
                                    fresh: false,
                                }),
                                move |_, owner, _| {
                                    mismatch_audit
                                        .cimd_client_id_mismatch(
                                            &owner, &client_id, counts.0, counts.1, counts.2,
                                            counts.3, counts.4,
                                        )
                                        .map_err(|_| crate::pairing_store::PairingError::Storage)
                                },
                            )
                            .await?;
                            return Ok(cimd_error_response(400, CIMD_HTML_INVALID));
                        }
                        Err(e) => {
                            return Ok(match e {
                                crate::oauth_cimd::CimdError::Network
                                | crate::oauth_cimd::CimdError::Timeout
                                | crate::oauth_cimd::CimdError::Limited => {
                                    cimd_error_response(503, CIMD_HTML_UNAVAILABLE)
                                }
                                _ => cimd_error_response(400, CIMD_HTML_INVALID),
                            });
                        }
                    }
                };
                let session_id = id.clone();
                let (pending, devices) = self
                    .pairing_work(
                        Some(OwnerGuard {
                            id,
                            csrf: None,
                            fresh: false,
                        }),
                        move |store, owner, now| {
                            Ok((
                                if let Some(client) = fetched {
                                    store.begin_cimd_oauth(
                                        &owner,
                                        &session_id,
                                        request,
                                        now,
                                        client,
                                    )?
                                } else {
                                    store.begin_oauth(&owner, &session_id, request, now)?
                                },
                                store.list(&owner)?,
                            ))
                        },
                    )
                    .await?;
                let host = url::Url::parse(&pending.client.client_id)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .unwrap_or_default();
                let identity = if pending.unverified {
                    "Unverified · self-asserted metadata, not first-party"
                } else {
                    "Operator registered, not first-party"
                };
                let mut body=format!("<h1>Authorize this client?</h1><p><strong>{}</strong> · {} · {}</p><p>{}. Grant intent does not authorize this request automatically. Select exactly one owned device and explicit tools. Tools and roots remain device-limited. File writes require separate owner approval. Managed environments use environment:read for discovery/status and environment:prepare for installation and verification under the device policy; verification can execute third-party package code. Dynamic task work uses workspace:read for content/results, workspace:write for new code revisions, and workspace:execute for running/cancelling code. Execution additionally requires explicit device-owner consent binding the workspace, environments and expiry; this consent covers changing task code and runs with the daemon OS account permissions.</p><p id=\"first-task-visibility\">Before you approve, confirm three things. The device list is the only machine this grant can call (name and id). The shared folders are the read and write directories from <code>fintetherd connect</code> on that device; a current device build prints a line that starts with \"shared read directory\". This page does not receive those paths, and it does not grant every file on the machine. Type only the tool names this client may call. The first fixture read needs <code>fs_read</code> only. Leave write tools out. Approving here does not approve a file write.</p><form method=\"post\" action=\"/oauth/consent\">{}{}<label>Device <select name=\"device_id\"><option value=\"\">Choose one device</option>",escape(&host),escape(&pending.client.client_name),escape(&pending.client.client_id),identity,hidden("csrf",&session.csrf),hidden("request_id",&pending.request_id));
                for device in devices {
                    let roots = self
                        .live_device_context
                        .lock()
                        .get(&device.device_id)
                        .cloned();
                    let root_hint = roots
                        .as_ref()
                        .map(|r| format!(" · live read {}", escape(&r.read_root)))
                        .unwrap_or_default();
                    body.push_str(&format!(
                        "<option value=\"{}\">{} · {}{root_hint}</option>",
                        escape(&device.device_id),
                        escape(&device.display_name),
                        escape(&device.device_id)
                    ));
                }
                body.push_str("</select></label><label>Explicit tool names <input name=\"scope\" maxlength=\"2048\"></label><button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button><button type=\"submit\" name=\"decision\" value=\"approve\">Approve selected device and tools</button></form><p>Options show live read directories only while that device is connected; an offline device stays listed by id but has no live directory on this page.</p><p>If password verification is older than15 minutes, re-authenticate from Account and restart this authorization request.</p>");
                let redirect_uri = pending.redirect_uri.clone();
                Ok(html_allowing_redirect(200, &body, Some(&redirect_uri)))
            }
            ("POST", "/oauth/consent") => {
                let id = cookie_value(&req, OWNER_COOKIE)?.ok_or_else(|| {
                    diag.deny(StatusCode::UNAUTHORIZED, "consent_session_missing")
                })?;
                let f = form(
                    &req,
                    &["csrf", "request_id", "device_id", "scope", "decision"],
                )
                .map_err(|status| {
                    diag.deny(
                        status,
                        if status == StatusCode::FORBIDDEN {
                            "consent_csrf_missing"
                        } else {
                            "consent_form_invalid"
                        },
                    )
                })?;
                let now = self.clock.now();
                let session = self.state.lock().sessions.get(&id, now).ok_or_else(|| {
                    diag.deny(StatusCode::UNAUTHORIZED, "consent_session_missing")
                })?;
                if !session.fresh(now) {
                    return Err(diag.deny(StatusCode::UNAUTHORIZED, "consent_session_stale"));
                }
                if !session::secret_eq(&session.csrf, &f["csrf"]) {
                    return Err(diag.deny(StatusCode::FORBIDDEN, "consent_csrf_mismatch"));
                }
                let decision = ConsentDecision {
                    session_id: id.clone(),
                    request_id: f["request_id"].clone(),
                    device_id: f["device_id"].clone(),
                    scope: f["scope"].split_whitespace().map(str::to_owned).collect(),
                    decision: f["decision"].clone(),
                };
                let location = self
                    .pairing_work(
                        Some(OwnerGuard {
                            id,
                            csrf: Some(f["csrf"].clone()),
                            fresh: true,
                        }),
                        move |store, owner, now| store.consent_oauth(&owner, decision, now),
                    )
                    .await
                    .map_err(|status| {
                        diag.deny(
                            status,
                            match status {
                                StatusCode::FORBIDDEN => "consent_pending_rejected",
                                StatusCode::UNAUTHORIZED => "consent_session_rejected",
                                StatusCode::BAD_REQUEST => "consent_request_invalid",
                                StatusCode::TOO_MANY_REQUESTS => "consent_limited",
                                StatusCode::SERVICE_UNAVAILABLE => "consent_unavailable",
                                _ => "consent_refused",
                            },
                        )
                    })?;
                // Chromium applies the consent document's form-action to this
                // redirect. The source is derived from the URI without its query,
                // so the authorization code stays out of the policy header.
                see_other_client(&location, &location)
            }
            _ => Err(StatusCode::METHOD_NOT_ALLOWED),
        }
    }
}

fn check_default_binding(
    owner: &Principal,
    b: &crate::pairing_store::DefaultTokenBinding,
    devices: &HashMap<String, crate::pairing_store::DefaultAdmission>,
    policy: &fintether_protocol::daemon_version::DaemonPolicy,
    key: &str,
) -> Result<(), crate::pairing_store::PairingError> {
    let a = devices
        .get(&b.device_id)
        .ok_or(crate::pairing_store::PairingError::Denied)?;
    if &a.owner != owner
        || a.public_key_hex != b.public_key_hex
        || b.gateway_signing_key_id != key
        || a.gateway_signing_key_id != key
        || policy.admit(&a.build).is_err()
    {
        return Err(crate::pairing_store::PairingError::Denied);
    }
    Ok(())
}

#[cfg(test)]
mod authorize_query_tests {
    use super::*;
    fn base_query() -> String {
        let challenge = "a".repeat(43);
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in [
            ("response_type", "code"),
            ("client_id", "https://client.example/doc"),
            ("redirect_uri", "http://127.0.0.1:1/cb"),
            ("resource", "https://owner.example:8844/mcp"),
            ("scope", "fintether.device"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", "st"),
        ] {
            q.append_pair(k, v);
        }
        q.finish()
    }
    #[test]
    fn authorize_query_ignores_unknown_and_rejects_duplicates() {
        let mut q = base_query();
        q.push_str("&vendor=ignored&extra=also");
        assert!(parse_authorize_query(&q).is_ok());
        q.push_str("&client%5Fid=https://evil.example/x");
        assert!(parse_authorize_query(&q).is_err());
    }
    #[test]
    fn authorize_query_rejects_request_jar_and_missing_scope() {
        let q = format!("{}&request=eyJ", base_query());
        assert!(parse_authorize_query(&q).is_err());
        let q = format!("{}&request_uri=https://evil", base_query());
        assert!(parse_authorize_query(&q).is_err());
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in [
            ("response_type", "code"),
            ("client_id", "https://client.example/doc"),
            ("redirect_uri", "http://127.0.0.1:1/cb"),
            ("resource", "https://owner.example:8844/mcp"),
            ("code_challenge", "a".repeat(43).as_str()),
            ("code_challenge_method", "S256"),
            ("state", "st"),
        ] {
            q.append_pair(k, v);
        }
        assert!(parse_authorize_query(&q.finish()).is_err());
    }
}

#[cfg(test)]
mod broker_policy_tests {
    use super::*;
    #[test]
    fn default_broker_authority_is_current_owner_key_device_and_policy_bound() {
        use crate::pairing_store::{DefaultAdmission, DefaultTokenBinding};
        use fintether_protocol::daemon_version::{DaemonBuild, DaemonPolicy};
        let owner = Principal {
            tenant_id: "t".into(),
            issuer: "https://issuer.invalid".into(),
            subject: "s".into(),
        };
        let a = DefaultAdmission {
            owner: owner.clone(),
            device_id: "device-a".into(),
            public_key_hex: "ab".repeat(32),
            gateway_signing_key_id: "gateway-a".into(),
            connection_count: 1,
            build: DaemonBuild::pairing_development(),
            tools: vec!["fs_read".into()],
        };
        let binding = DefaultTokenBinding {
            device_id: a.device_id.clone(),
            public_key_hex: a.public_key_hex.clone(),
            gateway_signing_key_id: a.gateway_signing_key_id.clone(),
        };
        let mut devices = HashMap::from([(a.device_id.clone(), a)]);
        let policy = DaemonPolicy::standard();
        assert!(check_default_binding(&owner, &binding, &devices, &policy, "gateway-a").is_ok());
        let revoked = DaemonPolicy::new("0.2.0", vec!["0.2.0".into()], vec![]).unwrap();
        assert!(check_default_binding(&owner, &binding, &devices, &revoked, "gateway-a").is_err());
        assert!(check_default_binding(&owner, &binding, &devices, &policy, "wrong-key").is_err());
        assert!(check_default_binding(
            &Principal {
                issuer: "https://other.invalid".into(),
                ..owner.clone()
            },
            &binding,
            &devices,
            &policy,
            "gateway-a"
        )
        .is_err());
        assert!(check_default_binding(
            &owner,
            &DefaultTokenBinding {
                device_id: "device-b".into(),
                ..binding.clone()
            },
            &devices,
            &policy,
            "gateway-a"
        )
        .is_err());
        devices.get_mut("device-a").unwrap().public_key_hex = "cd".repeat(32);
        assert!(check_default_binding(&owner, &binding, &devices, &policy, "gateway-a").is_err());
        assert!(
            check_default_binding(&owner, &binding, &HashMap::new(), &policy, "gateway-a").is_err()
        );
    }
}
