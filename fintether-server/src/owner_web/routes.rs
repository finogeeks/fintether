//! Reserved owner gateway route names. This table is the single list of
//! built-in paths that a mounted owner route may never shadow; the drift test
//! below fails when a route literal in `owner_web/` or `gateway.rs` is missing
//! from it. Dispatch itself stays in `route_inner` and `gateway.rs`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Match {
    /// The path itself.
    Exact,
    /// The path and everything below it.
    Prefix,
}

pub(crate) const BUILTIN_ROUTES: &[(&str, Match)] = &[
    // approvals.rs: JSON detail and decision, HTML page.
    ("/v1/approvals/", Match::Prefix),
    ("/approvals/", Match::Prefix),
    // transport.rs: device WebSocket upgrade.
    ("/v1/device/ws", Match::Exact),
    // mod.rs owner API machine route; pairing.rs device list forms post to
    // `/v1/devices/{unpair,revoke}`.
    ("/v1/devices/challenge", Match::Exact),
    ("/v1/diagnostics/connection", Match::Exact),
    ("/v1/diagnostics/device", Match::Exact),
    ("/v1/devices/unpair", Match::Exact),
    ("/v1/devices/revoke", Match::Exact),
    ("/v1/device-posture", Match::Exact),
    ("/v1/hardware-device-key", Match::Exact),
    // gateway.rs (legacy bearer listener; same names reserved).
    ("/v1/devices", Match::Exact),
    ("/v1/devices/online", Match::Exact),
    ("/v1/devices/rename", Match::Exact),
    ("/v1/tasks/", Match::Prefix),
    ("/v1/tools/call", Match::Exact),
    // pairing.rs, mod.rs, gateway.rs: enrollment.
    ("/v1/enroll", Match::Exact),
    ("/v1/enroll/confirm", Match::Exact),
    ("/v1/enroll/cancel", Match::Exact),
    ("/v1/enroll/direct", Match::Exact),
    ("/v1/enroll/mint", Match::Exact),
    // gateway_keys.rs via mod.rs.
    ("/v1/gateway-keys/prepare", Match::Exact),
    ("/v1/gateway-keys/activate", Match::Exact),
    // grants.rs, owner_app/default_reenable.rs via mod.rs.
    ("/v1/grants", Match::Exact),
    ("/v1/grants/revoke", Match::Exact),
    ("/v1/grants/default/reenable", Match::Exact),
    ("/v1/grants/default/reenable/request", Match::Exact),
    // owner_app.rs via mod.rs.
    ("/v1/integrations/bootstrap", Match::Exact),
    // oauth.rs.
    ("/v1/oauth/clients", Match::Exact),
    ("/oauth/authorize", Match::Exact),
    ("/oauth/register", Match::Exact),
    ("/v1/device-binding-codes", Match::Exact),
    ("/v1/device-binds", Match::Exact),
    ("/v1/device-binds/confirm", Match::Exact),
    ("/v1/device-binds/cancel", Match::Exact),
    ("/v1/device-binds/revoke", Match::Exact),
    ("/v1/agent-signins", Match::Exact),
    ("/v1/agent-signins/confirm", Match::Exact),
    ("/v1/agent-signins/cancel", Match::Exact),
    ("/v1/standard-device/ws", Match::Exact),
    ("/oauth/consent", Match::Exact),
    ("/oauth/token", Match::Exact),
    ("/oauth/owner-consent", Match::Exact),
    ("/mcp", Match::Exact),
    ("/.well-known/oauth-protected-resource", Match::Exact),
    ("/.well-known/oauth-protected-resource/mcp", Match::Exact),
    ("/.well-known/oauth-authorization-server", Match::Exact),
    ("/.well-known/fintether-gateway-keys", Match::Exact),
    // mod.rs: setup listener and owner pages.
    ("/setup", Match::Exact),
    ("/owner", Match::Exact),
    ("/owner/login", Match::Exact),
    ("/owner/logout", Match::Exact),
    ("/owner/reauth", Match::Exact),
    ("/owner/session", Match::Exact),
    ("/owner/upgrade", Match::Exact),
    ("/owner/devices", Match::Exact),
    ("/owner/diagnostics", Match::Exact),
    ("/owner/grant-signer.js", Match::Exact),
    ("/owner/grants", Match::Exact),
    ("/owner/grants/default/reenable/", Match::Prefix),
];

/// First path segment of every `/v1/` built-in route.
pub(crate) fn reserved_v1_segments() -> impl Iterator<Item = &'static str> {
    BUILTIN_ROUTES.iter().filter_map(|(path, _)| {
        path.strip_prefix("/v1/")
            .and_then(|rest| rest.split('/').next())
            .filter(|segment| !segment.is_empty())
    })
}

/// Accepts only `^/v1/[a-z][a-z0-9-]{1,31}/$` whose segment no built-in
/// route uses.
pub(crate) fn validate_mount_prefix(prefix: &str) -> anyhow::Result<()> {
    let segment = prefix
        .strip_prefix("/v1/")
        .and_then(|rest| rest.strip_suffix('/'))
        .unwrap_or("");
    let bytes = segment.as_bytes();
    anyhow::ensure!(
        (2..=32).contains(&bytes.len())
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-'),
        "owner route prefix must match ^/v1/[a-z][a-z0-9-]{{1,31}}/$"
    );
    anyhow::ensure!(
        !reserved_v1_segments().any(|reserved| reserved == segment),
        "owner route prefix overlaps a built-in route"
    );
    Ok(())
}

/// Raw-path check for mounted routes, applied before any decoding. Rejects
/// dot segments, encoded dots, slashes and backslashes, empty segments, and
/// raw or percent-encoded control bytes.
pub(crate) fn mount_path_is_safe(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let encoded_control = lower.as_bytes().windows(3).any(|w| {
        w[0] == b'%'
            && (matches!(w[1], b'0' | b'1') && w[2].is_ascii_hexdigit() || w[1..] == *b"7f")
    });
    !(path.contains("..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || path.contains('\\')
        || path.contains("//")
        || path.contains("/./")
        || path.ends_with("/.")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || encoded_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator_hooks::{OwnerRouteContext, OwnerRouteHandler, OwnerRouteMount};
    use crate::operator_hooks::{OwnerRouteReply, OwnerRouteRequest};
    use std::sync::Arc;

    struct TestRoutes;
    #[async_trait::async_trait]
    impl OwnerRouteHandler for TestRoutes {
        async fn handle(
            &self,
            _ctx: &dyn OwnerRouteContext,
            _req: OwnerRouteRequest<'_>,
        ) -> anyhow::Result<Option<OwnerRouteReply>> {
            Ok(None)
        }
    }
    fn mount(prefix: &str) -> anyhow::Result<OwnerRouteMount> {
        OwnerRouteMount::new(prefix, Arc::new(TestRoutes))
    }

    #[test]
    fn owner_route_mount_rejects_every_builtin_segment() {
        for (path, _) in BUILTIN_ROUTES {
            let candidate = match path.strip_prefix("/v1/") {
                Some(rest) => format!("/v1/{}/", rest.split('/').next().unwrap()),
                None => format!("{}/", path.trim_end_matches('/')),
            };
            assert!(mount(&candidate).is_err(), "{candidate} must be rejected");
        }
        for segment in [
            "approvals",
            "device",
            "devices",
            "enroll",
            "gateway-keys",
            "grants",
            "integrations",
            "oauth",
            "tasks",
            "tools",
        ] {
            assert!(reserved_v1_segments().any(|s| s == segment), "{segment}");
        }
    }

    #[test]
    fn owner_route_mount_validates_prefix_shape() {
        assert_eq!(mount("/v1/example/").unwrap().prefix(), "/v1/example/");
        assert!(mount("/v1/example-2/").is_ok());
        for bad in [
            "",
            "/",
            "/v1/",
            "/v1//",
            "/v1/../",
            "/v1/./",
            "/V1/example/",
            "/v1/Example/",
            "/v1/example",
            "/v1/example/y/",
            "/v1/x/",
            "/V1/x/",
            "/v1/X/",
            "/v1/x",
            "/v1/x/y/",
            "/v1/2example/",
            "/v1/-example/",
            "/v1/ex_ample/",
            "/v1/ex%61mple/",
            "/v2/example/",
            "v1/example/",
            "/example/",
            "/owner/example/",
        ] {
            assert!(mount(bad).is_err(), "{bad:?} must be rejected");
        }
        assert!(mount(&format!("/v1/a{}/", "b".repeat(31))).is_ok());
        assert!(mount(&format!("/v1/a{}/", "b".repeat(32))).is_err());
    }

    #[test]
    fn owner_route_path_safety_rejects_raw_and_encoded_tricks() {
        assert!(mount_path_is_safe("/v1/example/start"));
        assert!(mount_path_is_safe("/v1/example/a-b_c.d"));
        for bad in [
            "/v1/example/../grants",
            "/v1/example/%2e%2e/grants",
            "/v1/example/%2E%2E/",
            "/v1/example/%2e",
            "/v1/example/a%2fb",
            "/v1/example/a%2Fb",
            "/v1/example/a%5cb",
            "/v1/example/a%5Cb",
            "/v1/example/a\\b",
            "/v1/example//x",
            "/v1/example/./x",
            "/v1/example/.",
            "/v1/example/%00",
            "/v1/example/%0a",
            "/v1/example/%1F",
            "/v1/example/%7f",
            "/v1/example/a\0b",
            "/v1/example/a\nb",
            "/v1/example/a\rb",
            "/v1/example/a\tb",
            "/v1/example/a\x1fb",
            "/v1/example/a\x7fb",
        ] {
            assert!(!mount_path_is_safe(bad), "{bad:?} must be rejected");
        }
    }

    /// Every route-shaped string literal in the owner gateway and the legacy
    /// gateway router must be covered by `BUILTIN_ROUTES`.
    #[test]
    fn builtin_routes_table_matches_route_literals() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![root.join("gateway.rs")];
        for dir in ["owner_web", "owner_web/owner_app"] {
            for entry in std::fs::read_dir(root.join(dir)).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap();
                if path.extension().is_some_and(|e| e == "rs")
                    && !matches!(name, "routes.rs" | "a17_wire_fault.rs")
                {
                    files.push(path);
                }
            }
        }
        assert!(files.len() > 10, "drift scan found too few files");
        let mut checked = 0;
        let mut missing = Vec::new();
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let text = text
                .split("#[cfg(test)]\nmod tests {")
                .next()
                .unwrap_or_default();
            for literal in route_literals(text) {
                checked += 1;
                if !covered(&literal) {
                    missing.push(format!("{}: {literal}", file.display()));
                }
            }
        }
        assert!(checked > 50, "drift scan found too few literals: {checked}");
        assert!(
            missing.is_empty(),
            "routes missing from BUILTIN_ROUTES: {missing:#?}"
        );
    }

    const SCANNED: &[&str] = &[
        "/v1/",
        "/oauth/",
        "/owner",
        "/.well-known/",
        "/mcp",
        "/setup",
        "/approvals",
    ];

    /// Strings that start right after a `"` (plain or escaped) with a scanned
    /// prefix. A `{` placeholder ends the static part and is kept as a marker.
    fn route_literals(text: &str) -> Vec<String> {
        let mut found = Vec::new();
        for (i, _) in text.match_indices('"') {
            let rest = &text[i + 1..];
            if !SCANNED.iter().any(|p| rest.starts_with(p)) {
                continue;
            }
            let end = rest
                .find(|c: char| matches!(c, '"' | '\\' | '?' | '{') || c.is_whitespace())
                .unwrap_or(rest.len());
            let templated = rest[end..].starts_with('{');
            found.push(format!(
                "{}{}",
                &rest[..end],
                if templated { "{" } else { "" }
            ));
        }
        found
    }

    fn covered(literal: &str) -> bool {
        if let Some(stem) = literal.strip_suffix('{') {
            return BUILTIN_ROUTES.iter().any(|(path, kind)| {
                path.starts_with(stem) || (*kind == Match::Prefix && stem.starts_with(path))
            });
        }
        BUILTIN_ROUTES.iter().any(|(path, kind)| match kind {
            Match::Exact => *path == literal,
            Match::Prefix => literal.starts_with(path),
        })
    }

    #[test]
    fn drift_scan_flags_unknown_route_literals() {
        assert!(!covered("/v1/unknown/route"));
        assert!(!covered("/owner/unknown"));
        assert!(!covered("/v1/devic"));
        assert!(covered("/v1/devices/{"));
        assert!(covered("/v1/approvals/{"));
        let found = route_literals("x(\"/v1/grants\") y(\"<a href=\\\"/owner\\\">\") z(\"/mcp?\")");
        assert_eq!(found, ["/v1/grants", "/owner", "/mcp"]);
    }
}
