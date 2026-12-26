//! Error types for zentinel-modsec (Display and Error written out; they
//! were derived with thiserror).

use std::path::PathBuf;

/// Result type alias using the crate's Error type.
pub type Result<T> = std::result::Result<T, Error>;

/// Main error type for zentinel-modsec operations.
#[derive(Debug)]
pub enum Error {
    /// Error parsing a SecRule directive.
    Parse {
        /// Human-readable error message.
        message: String,
        /// Location in the source (file:line:col or line:col).
        location: String,
        /// The source text that caused the error (if available).
        source_text: Option<String>,
    },

    /// Error loading a rule file.
    RuleFileLoad {
        /// Path to the file that failed to load.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// Error compiling a regex pattern.
    RegexCompile {
        /// The pattern that failed to compile.
        pattern: String,
        /// Underlying regex error.
        source: regex::Error,
    },

    /// Error compiling an Aho-Corasick pattern set.
    PatternSet {
        /// Error message.
        message: String,
    },

    /// Error parsing an IP address or network.
    InvalidIp {
        /// The value that failed to parse.
        value: String,
        /// Error message.
        message: String,
    },

    /// Unknown variable name.
    UnknownVariable {
        /// The unknown variable name.
        name: String,
    },

    /// Unknown operator name.
    UnknownOperator {
        /// The unknown operator name.
        name: String,
    },

    /// Unknown transformation name.
    UnknownTransformation {
        /// The unknown transformation name.
        name: String,
    },

    /// Unknown action name.
    UnknownAction {
        /// The unknown action name.
        name: String,
    },

    /// Invalid action argument.
    InvalidActionArgument {
        /// The action name.
        action: String,
        /// Error message.
        message: String,
    },

    /// Rule is missing required 'id' action.
    MissingRuleId,

    /// Duplicate rule ID.
    DuplicateRuleId {
        /// The duplicate ID.
        id: u64,
    },

    /// Rule chain is incomplete.
    IncompleteChain,

    /// Error processing URI.
    ProcessUri {
        /// Error message.
        message: String,
    },

    /// Error processing request headers.
    ProcessRequestHeaders {
        /// Error message.
        message: String,
    },

    /// Error processing request body.
    ProcessRequestBody {
        /// Error message.
        message: String,
    },

    /// Error processing response headers.
    ProcessResponseHeaders {
        /// Error message.
        message: String,
    },

    /// Error processing response body.
    ProcessResponseBody {
        /// Error message.
        message: String,
    },

    /// Configuration error.
    Config {
        /// Error message.
        message: String,
    },

    /// Internal error (should not happen in normal operation).
    Internal {
        /// Error message.
        message: String,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse {
                message, location, ..
            } => write!(f, "parse error at {location}: {message}"),
            Self::RuleFileLoad { path, source } => {
                write!(f, "failed to load rule file {}: {source}", path.display())
            }
            Self::RegexCompile { pattern, source } => {
                write!(f, "invalid regex pattern '{pattern}': {source}")
            }
            Self::PatternSet { message } => write!(f, "invalid pattern set: {message}"),
            Self::InvalidIp { value, message } => {
                write!(f, "invalid IP address or network '{value}': {message}")
            }
            Self::UnknownVariable { name } => write!(f, "unknown variable: {name}"),
            Self::UnknownOperator { name } => write!(f, "unknown operator: @{name}"),
            Self::UnknownTransformation { name } => write!(f, "unknown transformation: t:{name}"),
            Self::UnknownAction { name } => write!(f, "unknown action: {name}"),
            Self::InvalidActionArgument { action, message } => {
                write!(f, "invalid argument for action '{action}': {message}")
            }
            Self::MissingRuleId => write!(f, "rule is missing required 'id' action"),
            Self::DuplicateRuleId { id } => write!(f, "duplicate rule id: {id}"),
            Self::IncompleteChain => write!(
                f,
                "incomplete rule chain: chain action without following rule"
            ),
            Self::ProcessUri { message } => write!(f, "failed to process URI: {message}"),
            Self::ProcessRequestHeaders { message } => {
                write!(f, "failed to process request headers: {message}")
            }
            Self::ProcessRequestBody { message } => {
                write!(f, "failed to process request body: {message}")
            }
            Self::ProcessResponseHeaders { message } => {
                write!(f, "failed to process response headers: {message}")
            }
            Self::ProcessResponseBody { message } => {
                write!(f, "failed to process response body: {message}")
            }
            Self::Config { message } => write!(f, "configuration error: {message}"),
            Self::Internal { message } => write!(f, "internal error: {message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RuleFileLoad { source, .. } => Some(source),
            Self::RegexCompile { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl Error {
    /// Create a parse error with location information.
    pub fn parse(message: impl Into<String>, location: impl Into<String>) -> Self {
        Self::Parse {
            message: message.into(),
            location: location.into(),
            source_text: None,
        }
    }

    /// Create a parse error with location and source text.
    pub fn parse_with_source(
        message: impl Into<String>,
        location: impl Into<String>,
        source_text: impl Into<String>,
    ) -> Self {
        Self::Parse {
            message: message.into(),
            location: location.into(),
            source_text: Some(source_text.into()),
        }
    }
}

/// Source location for error reporting.
#[derive(Debug, Clone, Default)]
pub struct SourceLocation {
    /// File path (if known).
    pub file: Option<PathBuf>,
    /// Line number (1-indexed).
    pub line: usize,
    /// Column number (1-indexed).
    pub column: usize,
}

impl std::fmt::Display for SourceLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(ref file) = self.file {
            write!(f, "{}:{}:{}", file.display(), self.line, self.column)
        } else {
            write!(f, "{}:{}", self.line, self.column)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    /// The messages thiserror wrote, kept as they were.
    #[test]
    fn messages_and_sources_are_unchanged() {
        let io = || std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let cases = [
            (Error::parse("bad", "f:1:2"), "parse error at f:1:2: bad"),
            (
                Error::RuleFileLoad {
                    path: "/r/a.conf".into(),
                    source: io(),
                },
                "failed to load rule file /r/a.conf: gone",
            ),
            (
                Error::InvalidIp {
                    value: "x".into(),
                    message: "m".into(),
                },
                "invalid IP address or network 'x': m",
            ),
            (
                Error::UnknownOperator { name: "zz".into() },
                "unknown operator: @zz",
            ),
            (
                Error::UnknownTransformation { name: "zz".into() },
                "unknown transformation: t:zz",
            ),
            (Error::MissingRuleId, "rule is missing required 'id' action"),
            (Error::DuplicateRuleId { id: 7 }, "duplicate rule id: 7"),
            (
                Error::IncompleteChain,
                "incomplete rule chain: chain action without following rule",
            ),
            (
                Error::Internal {
                    message: "m".into(),
                },
                "internal error: m",
            ),
        ];
        for (error, text) in cases {
            assert_eq!(error.to_string(), text);
        }
        let load = Error::RuleFileLoad {
            path: "a".into(),
            source: io(),
        };
        assert_eq!(
            load.source().map(ToString::to_string).as_deref(),
            Some("gone")
        );
        assert!(Error::parse("a", "b").source().is_none());
    }
}
