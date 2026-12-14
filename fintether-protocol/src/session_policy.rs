/// WebSocket close when a second authenticated session is rejected (newcomer).
pub const WS_CLOSE_DUPLICATE_SESSION: u16 = 4404;
/// WebSocket close when device is permanently revoked or re-enrollment is denied.
pub const WS_CLOSE_DEVICE_REVOKED: u16 = 4405;

/// Bounded mpsc capacity for per-session WebSocket frame forwarding (agent + gateway).
pub const WS_FRAME_CHANNEL_CAP: usize = 256;

/// Max bytes for tool-call `intent` strings (gateway + device).
pub const MAX_INTENT_LEN: usize = 512;

/// Max JSON HTTP body accepted on the admin API.
pub const MAX_HTTP_BODY_BYTES: usize = 1_048_576;

/// Max bytes for `delegate_task` goal text.
pub const MAX_DELEGATE_GOAL_BYTES: usize = 8_192;

/// Max PNG or JPEG bytes for one Standard-path computer-use screenshot.
/// The device and the gateway both use this cap.
pub const MAX_COMPUTER_IMAGE_BYTES: usize = 8 * 1024 * 1024;

/// PNG or JPEG magic. The device and the gateway use the same check.
pub fn computer_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else {
        None
    }
}

/// Benign enrollment removal, distinct from permanent key revocation.
pub const WS_CLOSE_DEVICE_UNPAIRED: u16 = 4406;
/// Session-only security-version/capability rejection; preserve pairing state.
pub const WS_CLOSE_DAEMON_VERSION_UNSUPPORTED: u16 = 4407;
/// Embedder ended the live socket (suspend, break-glass, or a failed lease
/// renewal). Pairing state is unchanged. The daemon may reconnect; the next
/// claim decides whether the session is admitted.
pub const WS_CLOSE_LIVE_SESSION_ENDED: u16 = 4408;
