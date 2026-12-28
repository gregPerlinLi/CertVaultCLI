//! Errors with a fixed exit code, so scripts can tell them apart.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Anything else, also what the server refuses as invalid
    Failed = 1,
    /// Wrong arguments; clap uses the same code
    Usage = 2,
    /// Not signed in, or the token is not valid (any more)
    SignIn = 3,
    /// Signed in, but not allowed
    Denied = 4,
    NotFound = 5,
    /// A name matches several certificates
    Ambiguous = 6,
    Network = 7,
    /// Rejected, cancelled or not answered in the web UI
    NotApproved = 8,
}

impl Kind {
    /// For --json
    pub fn name(self) -> &'static str {
        match self {
            Kind::Failed => "failed",
            Kind::Usage => "usage",
            Kind::SignIn => "sign_in",
            Kind::Denied => "denied",
            Kind::NotFound => "not_found",
            Kind::Ambiguous => "ambiguous",
            Kind::Network => "network",
            Kind::NotApproved => "not_approved",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Error {
    pub kind: Kind,
    pub message: String,
    /// How to go on; commands are between backticks
    pub hint: Option<String>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), hint: None }
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self::new(Kind::Failed, message)
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Says what was being done, e.g. the path of a file
    pub fn context(mut self, what: impl fmt::Display) -> Self {
        self.message = format!("{what}: {}", self.message);
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::failed(e.to_string())
    }
}
