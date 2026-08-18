//! Errors produced while building a [`super::Config`] from an environment map.

/// Everything that can go wrong turning `ELEF_*` env vars into a validated
/// [`super::Config`].
///
/// Every variant that references a bad value names both the offending env
/// var and the value it was given, so a misconfigured deployment can be
/// diagnosed from the error message alone.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A required env var (or combination of env vars) was not set.
    #[error("{0}")]
    MissingRequired(String),

    /// A value was syntactically or semantically invalid for its var.
    #[error("{var}: invalid value {value:?}: {reason}")]
    InvalidValue {
        /// The env var name, e.g. `ELEF_POOL_SIZE`.
        var: String,
        /// The raw string value that failed to parse.
        value: String,
        /// Human-readable reason it was rejected.
        reason: String,
    },

    /// `ELEF_DATABASE_URL` was set but could not be parsed as a postgres URL.
    #[error("ELEF_DATABASE_URL: invalid value {value:?}: {reason}")]
    InvalidDatabaseUrl {
        /// The raw URL string.
        value: String,
        /// Human-readable reason it was rejected.
        reason: String,
    },

    /// A cross-field validation rule was violated.
    #[error("{0}")]
    Validation(String),

    /// One or more `ELEF_*` env vars were set that this build does not
    /// recognize. Prefix a var with `ELEF_X_` to opt it out of this check
    /// (e.g. for vars consumed by an external wrapper script).
    #[error(
        "unrecognized ELEF_* environment variable(s): {}",
        .0.join(", ")
    )]
    UnknownVars(Vec<String>),
}

impl ConfigError {
    pub(crate) fn invalid(
        var: impl Into<String>,
        value: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        ConfigError::InvalidValue {
            var: var.into(),
            value: value.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn missing(msg: impl Into<String>) -> Self {
        ConfigError::MissingRequired(msg.into())
    }

    pub(crate) fn validation(msg: impl Into<String>) -> Self {
        ConfigError::Validation(msg.into())
    }
}
