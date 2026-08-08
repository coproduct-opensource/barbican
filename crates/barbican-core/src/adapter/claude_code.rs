//! Claude Code `PreToolUse` hook adapter.
//!
//! Claude Code invokes a PreToolUse hook with a JSON payload on stdin and reads
//! the decision from the hook's stdout. A hook that returns
//! `permissionDecision: "deny"` blocks the tool **even under
//! `--dangerously-skip-permissions`** — the absolute veto barbican relies on.
//! See <https://code.claude.com/docs/en/hooks-guide>.

use serde::Deserialize;

use crate::{Decision, HarnessAdapter, ToolCall};

/// The subset of the PreToolUse payload barbican reads. Unknown fields (e.g.
/// `transcript_path`, `permission_mode`) are ignored.
#[derive(Debug, Deserialize)]
struct PreToolUseInput {
    tool_name: String,
    #[serde(default)]
    tool_input: serde_json::Value,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
}

/// Adapter for the Claude Code PreToolUse hook interface.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClaudeCodeAdapter;

impl HarnessAdapter for ClaudeCodeAdapter {
    fn parse(&self, raw: &str) -> anyhow::Result<ToolCall> {
        let input: PreToolUseInput = serde_json::from_str(raw.trim())?;
        if input.tool_name.is_empty() {
            anyhow::bail!("PreToolUse payload has an empty tool_name");
        }
        Ok(ToolCall {
            tool: input.tool_name,
            input: input.tool_input,
            session_id: input.session_id,
            cwd: input.cwd,
        })
    }

    fn render(&self, decision: &Decision) -> String {
        // `Allow` defers to Claude Code's own permission flow (empty stdout,
        // exit 0) rather than force-allowing past the user's settings.
        let (verdict, reason) = match decision {
            Decision::Allow => return String::new(),
            Decision::Deny { reason } => ("deny", reason.as_str()),
            // A hook cannot substitute a tool result, so "route" is a deny whose
            // reason names the mediated tool to use instead.
            Decision::Route { reason, .. } => ("deny", reason.as_str()),
            Decision::Ask { reason } => ("ask", reason.as_str()),
        };
        serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": verdict,
                "permissionDecisionReason": reason,
            }
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_bash_pretooluse_payload() {
        let raw = r#"{
            "session_id": "sess-1",
            "cwd": "/work",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "echo hi" }
        }"#;
        let call = ClaudeCodeAdapter.parse(raw).unwrap();
        assert_eq!(call.tool, "Bash");
        assert_eq!(call.session_id.as_deref(), Some("sess-1"));
        assert_eq!(call.input["command"], "echo hi");
    }

    #[test]
    fn malformed_payload_is_an_error_not_a_toolcall() {
        assert!(ClaudeCodeAdapter.parse("not json").is_err());
        assert!(ClaudeCodeAdapter.parse(r#"{"tool_name":""}"#).is_err());
    }

    #[test]
    fn deny_renders_the_absolute_veto_shape() {
        let out = ClaudeCodeAdapter.render(&Decision::Route {
            to_tool: "nucleus_run".into(),
            reason: "use nucleus_run".into(),
        });
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert!(v["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("nucleus_run"));
    }

    #[test]
    fn allow_defers_with_empty_output() {
        assert_eq!(ClaudeCodeAdapter.render(&Decision::Allow), "");
    }
}
