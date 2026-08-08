//! The tool map: which native tools to intercept and how.

use std::collections::BTreeMap;

use serde::Deserialize;

/// Enforcement mode. v1 implements `Route`; the others are seams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Deny native fs/net/exec tools and steer the agent to the mediated
    /// equivalent, so the backend observes every read and write.
    #[default]
    Route,
    /// (Future) ask the backend for a verdict per native tool.
    Decide,
    /// Pass everything through — barbican disabled.
    Off,
}

/// Tools that always pass through untouched.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AllowList {
    /// Tool-name prefixes that are allowed (e.g. the mediated `mcp__nucleus`
    /// namespace).
    #[serde(default)]
    pub prefixes: Vec<String>,
    /// Exact tool names that are allowed (harness meta tools touching no
    /// sandbox resource).
    #[serde(default)]
    pub exact: Vec<String>,
}

/// The full tool map, parsed from `config/default.toml`.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    /// Which backend to route to (informational in v1; the Route classifier is
    /// backend-agnostic — the values in `route` name the backend's tools).
    #[serde(default = "default_backend")]
    pub backend: String,
    /// native tool name -> mediated replacement tool name.
    #[serde(default)]
    pub route: BTreeMap<String, String>,
    #[serde(default)]
    pub allow: AllowList,
}

fn default_backend() -> String {
    "nucleus".to_string()
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: Mode::default(),
            backend: default_backend(),
            route: BTreeMap::new(),
            allow: AllowList::default(),
        }
    }
}

impl Config {
    /// Parse a config from TOML text.
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }

    /// Whether a tool name is on the always-allow list.
    pub fn is_allowed(&self, tool: &str) -> bool {
        self.allow.exact.iter().any(|e| e == tool)
            || self.allow.prefixes.iter().any(|p| tool.starts_with(p))
    }
}
