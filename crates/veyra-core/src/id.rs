//! Identifier validation helpers.

/// Supported architecture identifiers in v0.1.
pub const ARCHITECTURES: &[&str] = &["x86_64", "aarch64", "riscv64", "armv7"];

/// Returns true if `s` is a valid reverse-DNS identifier.
///
/// Rules (manifest.md Section 5.1):
/// - at least two dot-separated labels
/// - each label matches `[A-Za-z][A-Za-z0-9_-]*`
/// - at most 255 characters
pub fn is_valid_reverse_dns(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| is_valid_label(label))
}

fn is_valid_label(label: &str) -> bool {
    let mut chars = label.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Returns true if `s` is a known architecture identifier.
pub fn is_valid_architecture(s: &str) -> bool {
    ARCHITECTURES.contains(&s)
}

/// Returns true if `s` is a valid entrypoint name.
pub fn is_valid_entrypoint_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_dns() {
        assert!(is_valid_reverse_dns("org.example.Editor"));
        assert!(is_valid_reverse_dns("org.veyra.Platform"));
        assert!(!is_valid_reverse_dns("editor"));
        assert!(!is_valid_reverse_dns("org..Editor"));
        assert!(!is_valid_reverse_dns("1org.example"));
        assert!(!is_valid_reverse_dns("org.example."));
    }

    #[test]
    fn architectures() {
        assert!(is_valid_architecture("x86_64"));
        assert!(is_valid_architecture("aarch64"));
        assert!(!is_valid_architecture("mips"));
    }
}
