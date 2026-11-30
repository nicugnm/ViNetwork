// SPDX-License-Identifier: MIT OR Apache-2.0
//! Findings of `vn check`, `vn build` and `vn verify`, printed one per line as `<level>: [<file>: ]<message>`.

use std::fmt;

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Fails the command.
    Error,
    /// Reported; does not fail the command.
    Warning,
    /// Information for the operator (what will need approval, and so on).
    Note,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diag {
    /// Severity.
    pub level: Level,
    /// Resource-relative file, if any.
    pub file: Option<String>,
    /// What and why.
    pub message: String,
}

impl Diag {
    /// An error.
    pub fn error(file: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            level: Level::Error,
            file: file.map(str::to_owned),
            message: message.into(),
        }
    }
    /// A warning.
    pub fn warning(file: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            level: Level::Warning,
            file: file.map(str::to_owned),
            message: message.into(),
        }
    }
    /// A note.
    pub fn note(message: impl Into<String>) -> Self {
        Self {
            level: Level::Note,
            file: None,
            message: message.into(),
        }
    }
}

impl fmt::Display for Diag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.level {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Note => "note",
        };
        match &self.file {
            Some(file) => write!(f, "{level}: {file}: {}", self.message),
            None => write!(f, "{level}: {}", self.message),
        }
    }
}

/// A list of findings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diags(pub Vec<Diag>);

impl Diags {
    /// Adds one.
    pub fn push(&mut self, d: Diag) {
        self.0.push(d);
    }
    /// Adds an error.
    pub fn error(&mut self, file: Option<&str>, message: impl Into<String>) {
        self.push(Diag::error(file, message));
    }
    /// Adds a warning.
    pub fn warning(&mut self, file: Option<&str>, message: impl Into<String>) {
        self.push(Diag::warning(file, message));
    }
    /// Adds a note.
    pub fn note(&mut self, message: impl Into<String>) {
        self.push(Diag::note(message));
    }
    /// True if any finding is an error.
    pub fn has_errors(&self) -> bool {
        self.0.iter().any(|d| d.level == Level::Error)
    }
    /// Number of findings at `level`.
    pub fn count(&self, level: Level) -> usize {
        self.0.iter().filter(|d| d.level == level).count()
    }
    /// Every line, errors first, in a stable order.
    pub fn render(&self) -> String {
        let mut sorted: Vec<&Diag> = self.0.iter().collect();
        sorted.sort_by(|a, b| a.level.cmp(&b.level));
        let mut s = String::new();
        for d in sorted {
            s.push_str(&d.to_string());
            s.push('\n');
        }
        s
    }
}
