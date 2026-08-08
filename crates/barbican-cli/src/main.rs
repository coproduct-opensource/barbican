//! `barbican` — the CLI entry point.
//!
//! Two subcommands:
//!   * `barbican hook` — the Claude Code PreToolUse hook (stdin JSON -> decision
//!     on stdout). This is what a running Claude Code session invokes per tool
//!     call, so it is tiny and fail-closed.
//!   * `barbican init` — wire the current project for a governed session
//!     (`.claude/settings.json` hook + deny backstop, `.mcp.json`, starter
//!     policy). Idempotent.

mod hook;
mod init;

use std::process::exit;

const USAGE: &str = "\
barbican — non-bypassable tool mediation for Claude Code

USAGE:
    barbican <COMMAND>

COMMANDS:
    hook           Run the PreToolUse hook (reads stdin, writes a decision to stdout).
                   Invoked by Claude Code per tool call; not meant to be run by hand.
    init [DIR]     Wire a project (default: current dir) for a governed session.
    help           Show this message.
    version        Show the version.
";

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("hook") => hook::run(),
        Some("init") => {
            let dir = args.next();
            exit(init::run(dir.as_deref()));
        }
        Some("version") | Some("--version") | Some("-V") => {
            println!("barbican {}", env!("CARGO_PKG_VERSION"));
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            print!("{USAGE}");
        }
        Some(other) => {
            eprintln!("barbican: unknown command `{other}`\n\n{USAGE}");
            exit(2);
        }
    }
}
