//! barbican-core — the framework seams for non-bypassable agent-tool mediation.
//!
//! Two axes generalize; v1 ships one implementation on each:
//!
//! * [`HarnessAdapter`] — how a harness's tool-call interception is parsed into a
//!   normalized [`ToolCall`], and how a [`Decision`] is rendered back into the
//!   harness's expected output. v1: [`adapter::claude_code::ClaudeCodeAdapter`].
//! * [`PolicyBackend`] — how a [`ToolCall`] is turned into a [`Decision`]. v1:
//!   [`backend::nucleus_route::NucleusRouteBackend`] (Route mode: deny the native
//!   fs/net/exec tools and steer the agent to the mediated equivalents).
//!
//! The pipeline a hook runs is just: `parse -> decide -> render`.

pub mod adapter;
pub mod backend;
pub mod config;

pub use config::{Config, Mode};

/// A normalized tool-call interception, independent of the harness it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    /// The tool the agent is invoking, as the harness names it (e.g. `"Bash"`,
    /// `"mcp__nucleus__nucleus_run"`).
    pub tool: String,
    /// The tool's input arguments, as the harness passes them.
    pub input: serde_json::Value,
    /// The harness session id, when present — the key that ties a session's
    /// reads and writes together for a stateful backend (IFC/taint continuity).
    pub session_id: Option<String>,
    /// The working directory the call was made from, when present.
    pub cwd: Option<String>,
}

/// What barbican decides to do with a [`ToolCall`].
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Let it proceed (a harness adapter renders this by deferring to the
    /// harness's own permission flow — barbican does not force-allow).
    Allow,
    /// Refuse it outright, with a reason surfaced to the agent.
    Deny { reason: String },
    /// Ask the human to confirm, with a reason.
    Ask { reason: String },
    /// Refuse the native tool and steer the agent to a mediated replacement.
    ///
    /// Renders as a deny plus a reason naming `to_tool`: interception hooks gate
    /// a call, they cannot substitute its result, so "route" is a deny that
    /// tells the agent where the governed path is.
    Route { to_tool: String, reason: String },
}

impl Decision {
    /// Whether this decision stops the call (deny/route/ask all halt the native
    /// execution; only `Allow` lets it through).
    pub fn blocks(&self) -> bool {
        !matches!(self, Decision::Allow)
    }
}

/// Parse a harness interception event and render decisions back to it.
pub trait HarnessAdapter {
    /// Parse the raw interception payload (e.g. a PreToolUse JSON line) into a
    /// [`ToolCall`]. An `Err` is a malformed/unknown event; the caller renders a
    /// fail-closed deny rather than letting the call through.
    fn parse(&self, raw: &str) -> anyhow::Result<ToolCall>;

    /// Render a [`Decision`] into exactly what the harness expects on stdout.
    fn render(&self, decision: &Decision) -> String;

    /// Render a fail-closed refusal for a payload that could not even be parsed,
    /// so a broken hook denies rather than silently allows.
    fn render_fail_closed(&self, reason: &str) -> String {
        self.render(&Decision::Deny {
            reason: reason.to_string(),
        })
    }
}

/// Turn a [`ToolCall`] into a [`Decision`].
pub trait PolicyBackend {
    fn decide(&self, call: &ToolCall) -> Decision;
}
