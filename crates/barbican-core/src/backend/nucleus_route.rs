//! The nucleus Route backend — a pure classifier, no network.
//!
//! Route mode's job is not to *decide* per call but to make the harness's native
//! fs/net/exec tools **unavailable**, forcing every governed action through the
//! mediated `nucleus_*` tools (surfaced by the nucleus MCP server) where the
//! proven kernel adjudicates it. Because reads and writes then share one
//! session, the backend's taint tracker sees the whole flow — which a design
//! that let native tools run could not.

use crate::{Config, Decision, Mode, PolicyBackend, ToolCall};

/// Classifies a tool call against the [`Config`] tool map.
#[derive(Debug, Clone)]
pub struct NucleusRouteBackend {
    config: Config,
}

impl NucleusRouteBackend {
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    fn route_reason(native: &str, mediated: &str) -> String {
        format!(
            "barbican: the built-in `{native}` tool is not mediated. Use `{mediated}` instead — \
             it runs through the nucleus sandbox and policy kernel, so the action is governed, \
             audited, and information-flow checked. Native filesystem/network/exec tools are \
             blocked here so nothing bypasses the kernel."
        )
    }
}

impl PolicyBackend for NucleusRouteBackend {
    fn decide(&self, call: &ToolCall) -> Decision {
        // Disabled: pass everything through.
        if self.config.mode == Mode::Off {
            return Decision::Allow;
        }
        // The mediated tools and harness meta tools go straight through.
        if self.config.is_allowed(&call.tool) {
            return Decision::Allow;
        }
        // A mapped native tool is refused and routed to its mediated twin. In
        // v1, `Decide` mode has no live verdict endpoint yet, so it behaves as
        // `Route` (the safe superset — never allows more than routing would).
        if let Some(mediated) = self.config.route.get(&call.tool) {
            return Decision::Route {
                to_tool: mediated.clone(),
                reason: Self::route_reason(&call.tool, mediated),
            };
        }
        // An unmapped tool is not one barbican governs — defer to the harness's
        // own permission flow. The map covers the known fs/net/exec surface;
        // extend it (and the belt-and-suspenders settings deny) for new tools.
        Decision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::from_toml(include_str!("../../../../config/default.toml")).unwrap()
    }

    fn call(tool: &str) -> ToolCall {
        ToolCall {
            tool: tool.to_string(),
            input: serde_json::json!({}),
            session_id: Some("s".into()),
            cwd: None,
        }
    }

    /// **Every native fs/net/exec tool is routed (denied + steered).** This is
    /// the enforcement the voluntary SKILL could not provide.
    #[test]
    fn native_tools_are_routed_to_their_mediated_twin() {
        let backend = NucleusRouteBackend::new(cfg());
        let cases = [
            ("Bash", "nucleus_run"),
            ("Read", "nucleus_read"),
            ("Write", "nucleus_write"),
            ("Edit", "nucleus_write"),
            ("MultiEdit", "nucleus_write"),
            ("NotebookEdit", "nucleus_write"),
            ("WebFetch", "nucleus_web_fetch"),
            ("WebSearch", "nucleus_web_search"),
            ("Glob", "nucleus_glob"),
            ("Grep", "nucleus_grep"),
        ];
        for (native, mediated) in cases {
            match backend.decide(&call(native)) {
                Decision::Route { to_tool, reason } => {
                    assert_eq!(to_tool, mediated, "{native} should route to {mediated}");
                    assert!(reason.contains(mediated));
                }
                other => panic!("{native} should be routed, got {other:?}"),
            }
        }
    }

    /// The mediated MCP tools and harness meta tools pass through.
    #[test]
    fn mediated_and_meta_tools_pass_through() {
        let backend = NucleusRouteBackend::new(cfg());
        for tool in [
            "mcp__nucleus__nucleus_run",
            "nucleus_read",
            "TodoWrite",
            "ExitPlanMode",
        ] {
            assert_eq!(backend.decide(&call(tool)), Decision::Allow, "{tool}");
        }
    }

    /// An unmapped tool is deferred, not blanket-denied (barbican governs the
    /// known dangerous surface, not everything).
    #[test]
    fn unmapped_tool_is_deferred() {
        let backend = NucleusRouteBackend::new(cfg());
        assert_eq!(backend.decide(&call("SomeFutureTool")), Decision::Allow);
    }

    /// `mode = off` disables barbican entirely.
    #[test]
    fn off_mode_allows_native_tools() {
        let mut c = cfg();
        c.mode = Mode::Off;
        let backend = NucleusRouteBackend::new(c);
        assert_eq!(backend.decide(&call("Bash")), Decision::Allow);
    }
}
