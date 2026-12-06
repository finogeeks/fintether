use std::collections::HashSet;

/// Validate a display label: 1–64 Unicode chars after trim; no control characters.
pub fn validate_display_name(raw: &str) -> anyhow::Result<String> {
    let s = raw.trim();
    if s.is_empty() {
        anyhow::bail!("display_name must not be empty");
    }
    if s.chars().count() > 64 {
        anyhow::bail!("display_name exceeds 64 characters");
    }
    if s.chars().any(char::is_control) {
        anyhow::bail!("display_name must not contain control characters");
    }
    Ok(s.to_string())
}

/// Pick a unique display name for `base` within `taken` (suffix `-2`, `-3`, …).
pub fn uniquify_display_name(base: &str, taken: &HashSet<String>) -> String {
    let base = base.to_string();
    if !taken.contains(&base) {
        return base;
    }
    for n in 2..=9999 {
        let candidate = if base.len() + 1 + n.to_string().len() <= 64 {
            format!("{base}-{n}")
        } else {
            let trim = 64usize.saturating_sub(1 + n.to_string().len());
            format!("{}-{n}", &base[..trim])
        };
        if !taken.contains(&candidate) {
            return candidate;
        }
    }
    format!("{base}-{}", ulid::Ulid::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_too_long() {
        assert!(validate_display_name("").is_err());
        assert!(validate_display_name(&"x".repeat(65)).is_err());
    }

    #[test]
    fn allows_unicode_and_rejects_controls() {
        assert!(validate_display_name("办公室 Mac").is_ok());
        assert!(validate_display_name("a\nb").is_err());
    }

    #[test]
    fn suffix_on_collision() {
        let taken = HashSet::from(["desk".into(), "desk-2".into()]);
        assert_eq!(uniquify_display_name("desk", &taken), "desk-3");
    }
}
