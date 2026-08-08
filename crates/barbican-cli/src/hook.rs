//! `barbican hook` — the Claude Code PreToolUse hook.
//!
//! Claude Code pipes a PreToolUse JSON payload on stdin and reads the decision
//! from stdout. This runs `parse -> decide -> render` and prints the decision.
//! It is deliberately tiny and static so per-tool-call latency is sub-millisecond,
//! and **fail-closed**: any error denies rather than letting the call through.
//!
//! Config resolution: `$BARBICAN_CONFIG` (a TOML path) if set, otherwise the
//! tool map compiled into the binary, so the hook works with no external file.

use std::io::Read;

use barbican_core::adapter::claude_code::ClaudeCodeAdapter;
use barbican_core::backend::nucleus_route::NucleusRouteBackend;
use barbican_core::{Config, HarnessAdapter, PolicyBackend};

/// The default tool map, embedded so the hook is self-contained.
const EMBEDDED_CONFIG: &str = include_str!("../../../config/default.toml");

fn load_config() -> anyhow::Result<Config> {
    match std::env::var("BARBICAN_CONFIG") {
        Ok(path) if !path.trim().is_empty() => {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| anyhow::anyhow!("reading BARBICAN_CONFIG={path}: {e}"))?;
            Config::from_toml(&text)
        }
        _ => Config::from_toml(EMBEDDED_CONFIG),
    }
}

/// Run the hook: stdin JSON -> decision on stdout. Always exits 0 (the decision
/// travels in the JSON, not the exit code).
pub fn run() {
    let adapter = ClaudeCodeAdapter;

    // A config that will not load is a broken deployment — deny every call it is
    // asked about rather than silently allowing the native path.
    let backend = match load_config() {
        Ok(config) => NucleusRouteBackend::new(config),
        Err(e) => {
            print!(
                "{}",
                adapter.render_fail_closed(&format!(
                    "barbican is misconfigured and is failing closed: {e}"
                ))
            );
            return;
        }
    };

    let mut raw = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
        print!(
            "{}",
            adapter.render_fail_closed(&format!("barbican could not read the hook payload: {e}"))
        );
        return;
    }

    let output = match adapter.parse(&raw) {
        Ok(call) => adapter.render(&backend.decide(&call)),
        Err(e) => adapter.render_fail_closed(&format!(
            "barbican could not parse the tool call and is failing closed: {e}"
        )),
    };
    print!("{output}");
}
