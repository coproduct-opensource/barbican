//! `barbican init` — wire a project for a governed Claude Code session.
//!
//! Writes, idempotently and without clobbering unrelated keys:
//!   * `.claude/barbican.podspec.yaml` — the nucleus policy (starter, editable)
//!   * `.mcp.json` — the nucleus MCP server that surfaces the mediated tools
//!   * `.claude/settings.json` — the PreToolUse hook (→ `barbican hook`) and the
//!     belt-and-suspenders native-tool `deny` list
//!
//! Re-running is safe: existing entries are matched and left in place.

use std::path::{Path, PathBuf};

use barbican_core::Config;
use serde_json::{json, Value};

const EMBEDDED_CONFIG: &str = include_str!("../../../config/default.toml");
const STARTER_PODSPEC: &str = include_str!("../assets/starter.podspec.yaml");

/// Entry point. Returns a process exit code.
pub fn run(dir: Option<&str>) -> i32 {
    match try_run(dir) {
        Ok(report) => {
            print!("{report}");
            0
        }
        Err(e) => {
            eprintln!("barbican init: {e}");
            1
        }
    }
}

fn try_run(dir: Option<&str>) -> anyhow::Result<String> {
    let root = match dir {
        Some(d) => PathBuf::from(d),
        None => std::env::current_dir()?,
    };
    let exe = std::env::current_exe()?;
    let config = Config::from_toml(EMBEDDED_CONFIG)?;
    let native: Vec<String> = config.route.keys().cloned().collect();
    let matcher = native.join("|");

    let claude_dir = root.join(".claude");
    std::fs::create_dir_all(&claude_dir)?;
    let mut log = String::new();

    // 1. Starter policy (never overwrite an existing one).
    let podspec = claude_dir.join("barbican.podspec.yaml");
    if podspec.exists() {
        log.push_str(&format!("  kept  {} (exists)\n", podspec.display()));
    } else {
        std::fs::write(&podspec, STARTER_PODSPEC)?;
        log.push_str(&format!("  wrote {}\n", podspec.display()));
    }

    // 2. The nucleus MCP server (leave an existing `nucleus` server untouched).
    let mcp_path = root.join(".mcp.json");
    let mut mcp = read_json(&mcp_path)?;
    let servers = ensure_object(&mut mcp, "mcpServers");
    if servers.get("nucleus").is_some() {
        log.push_str(&format!(
            "  kept  {} (nucleus server already present)\n",
            mcp_path.display()
        ));
    } else {
        servers.insert(
            "nucleus".to_string(),
            json!({
                "command": "nucleus-mcp",
                "args": [
                    "--proxy-url", "http://127.0.0.1:8080",
                    "--spec", podspec.to_string_lossy(),
                    "--kernel-trace", "/tmp/nucleus-mcp-decisions.jsonl"
                ],
                "env": {
                    "NUCLEUS_MCP_ACTOR": "claude-code",
                    "NUCLEUS_MCP_AUTH_SECRET": "${NUCLEUS_AUTH_SECRET}"
                }
            }),
        );
        write_json(&mcp_path, &mcp)?;
        log.push_str(&format!(
            "  wrote {} (nucleus MCP server)\n",
            mcp_path.display()
        ));
    }

    // 3. Settings: the PreToolUse hook + the deny backstop.
    let settings_path = claude_dir.join("settings.json");
    let mut settings = read_json(&settings_path)?;
    let hook_cmd = format!("{} hook", exe.display());
    let added_hook = ensure_pretooluse_hook(&mut settings, &matcher, &hook_cmd);
    let added_deny = ensure_deny(&mut settings, &native);
    write_json(&settings_path, &settings)?;
    log.push_str(&format!(
        "  wrote {} (PreToolUse hook{}, deny backstop{})\n",
        settings_path.display(),
        if added_hook { "" } else { " already present" },
        if added_deny { "" } else { " already present" },
    ));

    Ok(format!(
        "barbican: wired {}\n{}\nNext:\n  \
         1) export NUCLEUS_AUTH_SECRET=\"$(openssl rand -hex 32)\"\n  \
         2) start the policy kernel:\n       \
         nucleus-tool-proxy --spec {} --listen 127.0.0.1:8080 --auth-secret \"$NUCLEUS_AUTH_SECRET\"\n  \
         3) run `claude` here — native Bash/Read/Write/… are blocked; use the mediated nucleus_* tools.\n\
         \nEdit the policy in {}.\n",
        root.display(),
        log,
        podspec.display(),
        podspec.display(),
    ))
}

// ── JSON helpers (careful, idempotent, non-clobbering) ──────────────────────

fn read_json(path: &Path) -> anyhow::Result<Value> {
    if !path.exists() {
        return Ok(json!({}));
    }
    let text = std::fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    let v: Value =
        serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    if !v.is_object() {
        anyhow::bail!("{} is not a JSON object", path.display());
    }
    Ok(v)
}

fn write_json(path: &Path, v: &Value) -> anyhow::Result<()> {
    let mut s = serde_json::to_string_pretty(v)?;
    s.push('\n');
    std::fs::write(path, s)?;
    Ok(())
}

/// Get `root[key]` as a mutable object, creating it if missing.
fn ensure_object<'a>(root: &'a mut Value, key: &str) -> &'a mut serde_json::Map<String, Value> {
    let obj = root.as_object_mut().expect("root is an object");
    obj.entry(key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("value is an object")
}

/// Ensure a PreToolUse entry running `cmd` exists. Returns true if it was added.
fn ensure_pretooluse_hook(settings: &mut Value, matcher: &str, cmd: &str) -> bool {
    let hooks = ensure_object(settings, "hooks");
    let pre = hooks
        .entry("PreToolUse")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .expect("PreToolUse is an array");
    // Already wired if any entry runs our command.
    let present = pre.iter().any(|entry| {
        entry
            .get("hooks")
            .and_then(|h| h.as_array())
            .map(|arr| {
                arr.iter()
                    .any(|h| h.get("command").and_then(|c| c.as_str()) == Some(cmd))
            })
            .unwrap_or(false)
    });
    if present {
        return false;
    }
    pre.push(json!({
        "matcher": matcher,
        "hooks": [{ "type": "command", "command": cmd }]
    }));
    true
}

/// Union `tools` into `permissions.deny`. Returns true if anything was added.
fn ensure_deny(settings: &mut Value, tools: &[String]) -> bool {
    let perms = ensure_object(settings, "permissions");
    let deny = perms
        .entry("deny")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .expect("deny is an array");
    let mut changed = false;
    for tool in tools {
        let already = deny.iter().any(|d| d.as_str() == Some(tool.as_str()));
        if !already {
            deny.push(Value::String(tool.clone()));
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_and_deny_are_idempotent_and_preserve_other_keys() {
        let mut s = json!({ "permissions": { "allow": ["mcp__nucleus"] }, "custom": 1 });
        assert!(ensure_pretooluse_hook(
            &mut s,
            "Bash|Read",
            "/x/barbican hook"
        ));
        assert!(ensure_deny(&mut s, &["Bash".into(), "Read".into()]));
        // Second pass adds nothing.
        assert!(!ensure_pretooluse_hook(
            &mut s,
            "Bash|Read",
            "/x/barbican hook"
        ));
        assert!(!ensure_deny(&mut s, &["Bash".into(), "Read".into()]));

        // Unrelated keys survive; our keys are present exactly once.
        assert_eq!(s["custom"], 1);
        assert_eq!(s["permissions"]["allow"][0], "mcp__nucleus");
        assert_eq!(s["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        let deny = s["permissions"]["deny"].as_array().unwrap();
        assert_eq!(deny.len(), 2);
        assert!(deny.iter().any(|d| d == "Bash"));
    }

    #[test]
    fn existing_deny_entries_are_unioned_not_duplicated() {
        let mut s = json!({ "permissions": { "deny": ["Bash"] } });
        assert!(ensure_deny(&mut s, &["Bash".into(), "Write".into()]));
        let deny = s["permissions"]["deny"].as_array().unwrap();
        assert_eq!(deny.len(), 2, "Bash not duplicated, Write added");
    }
}
