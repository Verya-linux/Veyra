//! Restricted Semantic Version range syntax (`runtime.md` Section 7.1).

use std::cmp::Ordering;

use semver::Version;

use veyra_core::error::{Result, VeyraError};

/// A parsed version range.
#[derive(Debug, Clone)]
pub struct VersionRange {
    /// Disjunction of conjunctions.
    alternatives: Vec<Vec<Comparator>>,
}

#[derive(Debug, Clone)]
enum Comparator {
    Exact(Version),
    NotEqual(Version),
    Greater(Version),
    GreaterEq(Version),
    Less(Version),
    LessEq(Version),
    Caret(Version),
    Tilde(Version),
}

impl VersionRange {
    /// Parse a range string.
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(VeyraError::Validation(
                "version range must not be empty".to_string(),
            ));
        }
        let mut alternatives = Vec::new();
        for alt in input.split("||") {
            let alt = alt.trim();
            if alt.is_empty() {
                return Err(VeyraError::Validation(format!(
                    "empty alternative in version range '{input}'"
                )));
            }
            let mut comparators = Vec::new();
            for token in alt.split_whitespace() {
                comparators.push(parse_comparator(token)?);
            }
            if comparators.is_empty() {
                return Err(VeyraError::Validation(format!(
                    "empty alternative in version range '{input}'"
                )));
            }
            alternatives.push(comparators);
        }
        Ok(VersionRange { alternatives })
    }

    /// Returns true if `version` matches the range.
    pub fn matches(&self, version: &Version) -> bool {
        self.alternatives
            .iter()
            .any(|alt| alt.iter().all(|c| c.matches(version)))
    }
}

fn parse_version(token: &str) -> Result<Version> {
    if token.contains('*') || token.contains('x') || token.contains('X') {
        return Err(VeyraError::Validation(format!(
            "wildcard comparators are not supported: '{token}'"
        )));
    }
    let normalized = if token.matches('.').count() == 1 {
        format!("{token}.0")
    } else {
        token.to_string()
    };
    Version::parse(&normalized)
        .map_err(|e| VeyraError::Validation(format!("invalid version '{token}': {e}")))
}

fn parse_comparator(token: &str) -> Result<Comparator> {
    if let Some(rest) = token.strip_prefix(">=") {
        return Ok(Comparator::GreaterEq(parse_version(rest)?));
    }
    if let Some(rest) = token.strip_prefix("<=") {
        return Ok(Comparator::LessEq(parse_version(rest)?));
    }
    if let Some(rest) = token.strip_prefix("!=") {
        return Ok(Comparator::NotEqual(parse_version(rest)?));
    }
    if let Some(rest) = token.strip_prefix('>') {
        return Ok(Comparator::Greater(parse_version(rest)?));
    }
    if let Some(rest) = token.strip_prefix('<') {
        return Ok(Comparator::Less(parse_version(rest)?));
    }
    if let Some(rest) = token.strip_prefix('=') {
        return Ok(Comparator::Exact(parse_version(rest)?));
    }
    if let Some(rest) = token.strip_prefix('^') {
        return Ok(Comparator::Caret(parse_version(rest)?));
    }
    if let Some(rest) = token.strip_prefix('~') {
        return Ok(Comparator::Tilde(parse_version(rest)?));
    }
    Ok(Comparator::Exact(parse_version(token)?))
}

impl Comparator {
    fn matches(&self, v: &Version) -> bool {
        match self {
            Comparator::Exact(target) => version_eq(v, target),
            Comparator::NotEqual(target) => !version_eq(v, target),
            Comparator::Greater(target) => cmp(v, target) == Ordering::Greater,
            Comparator::GreaterEq(target) => cmp(v, target) != Ordering::Less,
            Comparator::Less(target) => cmp(v, target) == Ordering::Less,
            Comparator::LessEq(target) => cmp(v, target) != Ordering::Greater,
            Comparator::Caret(target) => {
                if cmp(v, target) == Ordering::Less {
                    return false;
                }
                if target.major > 0 {
                    v.major == target.major
                } else if target.minor > 0 {
                    v.major == 0 && v.minor == target.minor
                } else {
                    v.major == 0 && v.minor == 0 && v.patch == target.patch
                }
            }
            Comparator::Tilde(target) => {
                cmp(v, target) != Ordering::Less
                    && v.major == target.major
                    && v.minor == target.minor
            }
        }
    }
}

/// Compare ignoring build metadata (SemVer precedence).
fn cmp(a: &Version, b: &Version) -> Ordering {
    a.cmp(b)
}

/// Equality ignoring build metadata.
fn version_eq(a: &Version, b: &Version) -> bool {
    a.major == b.major && a.minor == b.minor && a.patch == b.patch && a.pre == b.pre
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn exact_and_two_component() {
        let r = VersionRange::parse("1.2").unwrap();
        assert!(r.matches(&v("1.2.0")));
        assert!(!r.matches(&v("1.2.1")));
    }

    #[test]
    fn caret() {
        let r = VersionRange::parse("^1.2.3").unwrap();
        assert!(r.matches(&v("1.2.3")));
        assert!(r.matches(&v("1.9.0")));
        assert!(!r.matches(&v("2.0.0")));
        assert!(!r.matches(&v("1.2.2")));
    }

    #[test]
    fn caret_zero() {
        let r = VersionRange::parse("^0.2.3").unwrap();
        assert!(r.matches(&v("0.2.9")));
        assert!(!r.matches(&v("0.3.0")));
    }

    #[test]
    fn tilde() {
        let r = VersionRange::parse("~1.2.3").unwrap();
        assert!(r.matches(&v("1.2.9")));
        assert!(!r.matches(&v("1.3.0")));
    }

    #[test]
    fn and_or_not_equal() {
        let r = VersionRange::parse("^1.2.3 !=1.2.5").unwrap();
        assert!(r.matches(&v("1.2.4")));
        assert!(!r.matches(&v("1.2.5")));

        let r = VersionRange::parse("^1.2.3 || ~2.0.0").unwrap();
        assert!(r.matches(&v("1.5.0")));
        assert!(r.matches(&v("2.0.5")));
        assert!(!r.matches(&v("2.1.0")));
    }

    #[test]
    fn wildcards_rejected() {
        assert!(VersionRange::parse("1.2.x").is_err());
        assert!(VersionRange::parse("1.*").is_err());
    }
}
