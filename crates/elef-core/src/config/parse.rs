//! Low-level env-value parsing helpers shared across the config module.
//!
//! Every function takes the source var name so it can produce a
//! [`ConfigError`] that names both the var and the offending value.

use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

use super::error::ConfigError;

/// Parse a boolean env value. Accepts `0`/`1`/`true`/`false`/`on`/`off`,
/// case-insensitive.
pub(super) fn parse_bool(var: &str, raw: &str) -> Result<bool, ConfigError> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" => Ok(true),
        "0" | "false" | "off" => Ok(false),
        _ => Err(ConfigError::invalid(
            var,
            raw,
            "expected one of: 0, 1, true, false, on, off",
        )),
    }
}

/// Parse a duration: a bare integer is seconds, anything else is parsed
/// with `humantime` (`"5m"`, `"1h30m"`, ...).
pub(super) fn parse_duration(var: &str, raw: &str) -> Result<Duration, ConfigError> {
    if let Ok(secs) = raw.parse::<u64>() {
        return Ok(Duration::from_secs(secs));
    }
    humantime::parse_duration(raw).map_err(|e| ConfigError::invalid(var, raw, e.to_string()))
}

/// Parse a duration where `0` means "disabled".
pub(super) fn parse_duration_opt(var: &str, raw: &str) -> Result<Option<Duration>, ConfigError> {
    let d = parse_duration(var, raw)?;
    Ok(if d.is_zero() { None } else { Some(d) })
}

/// Parse an unsigned integer, producing a var-scoped error (including for
/// negative input, which `u32`/`u16`'s own parser rejects but with a
/// generic message).
pub(super) fn parse_uint<T>(var: &str, raw: &str) -> Result<T, ConfigError>
where
    T: FromStr,
{
    raw.parse::<T>()
        .map_err(|_| ConfigError::invalid(var, raw, "expected a non-negative integer"))
}

/// Parse a `SocketAddr`.
pub(super) fn parse_socket_addr(var: &str, raw: &str) -> Result<SocketAddr, ConfigError> {
    raw.parse::<SocketAddr>()
        .map_err(|e| ConfigError::invalid(var, raw, e.to_string()))
}

/// Parse any `FromStr` enum whose `Err` is a human-readable `String`
/// (or converts into one), wrapping failures with the var name.
pub(super) fn parse_enum<T>(var: &str, raw: &str) -> Result<T, ConfigError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    raw.parse::<T>()
        .map_err(|e| ConfigError::invalid(var, raw, e.to_string()))
}

/// Split a comma-separated env value into a trimmed, non-empty `Vec<String>`.
pub(super) fn parse_comma_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
// Test durations mirror plain-seconds env values; not worth expressing as
// multiplication just to satisfy this pedantic lint.
#[allow(clippy::duration_suboptimal_units)]
mod tests {
    use super::*;

    #[test]
    fn bool_accepts_all_documented_forms() {
        for v in ["1", "true", "TRUE", "True", "on", "ON"] {
            assert!(parse_bool("X", v).unwrap(), "{v}");
        }
        for v in ["0", "false", "FALSE", "False", "off", "OFF"] {
            assert!(!parse_bool("X", v).unwrap(), "{v}");
        }
        assert!(parse_bool("X", "yes").is_err());
    }

    #[test]
    fn duration_bare_int_is_seconds() {
        assert_eq!(parse_duration("X", "5").unwrap(), Duration::from_secs(5));
    }

    #[test]
    fn duration_humantime_form() {
        assert_eq!(parse_duration("X", "5m").unwrap(), Duration::from_secs(300));
    }

    #[test]
    fn duration_zero_is_none_in_opt_form() {
        assert_eq!(parse_duration_opt("X", "0").unwrap(), None);
        assert_eq!(
            parse_duration_opt("X", "5").unwrap(),
            Some(Duration::from_secs(5))
        );
    }

    #[test]
    fn duration_rejects_garbage() {
        assert!(parse_duration("X", "not-a-duration").is_err());
    }

    #[test]
    fn uint_rejects_negative() {
        let e = parse_uint::<u32>("ELEF_POOL_SIZE", "-5").unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("ELEF_POOL_SIZE"));
        assert!(msg.contains("-5"));
    }

    #[test]
    fn comma_list_trims_and_drops_empty() {
        assert_eq!(
            parse_comma_list(" a, b ,,c"),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
    }
}
