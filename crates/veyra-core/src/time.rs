//! RFC 3339 timestamp helpers.

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::{Result, VeyraError};

/// Current UTC time formatted as RFC 3339.
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Parse an RFC 3339 timestamp.
pub fn parse_rfc3339(s: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339)
        .map_err(|e| VeyraError::Validation(format!("invalid RFC 3339 timestamp '{s}': {e}")))
}

/// Returns true if `now` is within `[not_before, not_after]`.
pub fn within_window(now: OffsetDateTime, not_before: &str, not_after: &str) -> Result<bool> {
    let start = parse_rfc3339(not_before)?;
    let end = parse_rfc3339(not_after)?;
    if end <= start {
        return Err(VeyraError::Validation(
            "validity.not_after must be later than validity.not_before".to_string(),
        ));
    }
    Ok(now >= start && now <= end)
}
