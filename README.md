# barbican

**Non-bypassable mediation for AI-agent tool calls, at the harness boundary.**

Most agent guardrails live in the prompt ("please prefer the safe tools") or in an
MCP gateway (which only sees the tools the agent *calls out to*, never the harness's
own built-in `Bash`/`Read`/`Write`). Both leak: models pick forbidden tools **37–68%**
of the time even when told not to ([arXiv 2605.18414](https://arxiv.org/pdf/2605.18414)).

barbican closes that gap. It intercepts an agent harness's **native** tool calls at
the point of interaction and routes them through a pluggable policy backend — so a
compromised agent cannot sidestep the mediation by using a built-in tool.

- **v1**: a [Claude Code](https://code.claude.com) **PreToolUse hook** (a static Rust
  binary) whose `deny` is *absolute* — it blocks a native tool even under
  `--dangerously-skip-permissions`. Backend: [nucleus](https://github.com/coproduct-opensource/nucleus),
  whose proven complete-mediation + IFC kernel then adjudicates every action.
- **Generalizable by design**: two trait seams — `HarnessAdapter` (how tool calls are
  intercepted: Claude Code today; MCP/Cursor/OpenClaw later) and `PolicyBackend` (how
  they're decided: nucleus today; OPA/static-policy/webhook later).

## How it works (Route mode)

```
Claude Code ── PreToolUse ──▶ barbican hook ──▶ deny native Bash/Read/Write/…
   │                                              with "use nucleus_run instead"
   └── nucleus_* (MCP) ──────▶ nucleus-mcp ──▶ tool-proxy ──▶ proven kernel
                               (sees every read AND write → IFC/lethal-trifecta holds)
```

The hook makes native tools **unavailable**; the mediated `nucleus_*` tools (surfaced by
the nucleus MCP server) are the only way to touch files/network/exec, and they run
through the kernel. Because reads *and* writes share one session, the backend's taint
tracker sees the full flow — which a "gate the native tool and let it run" design cannot.

## Install

Two commands. `barbican` bundles both the hook and the project wiring, so you do
**not** clone this repo (or nucleus) to use it:

```bash
brew install coproduct-opensource/tap/barbican   # the enforcement layer
brew install coproduct-opensource/tap/nucleus    # the policy kernel it adjudicates through
```

Then, in any project:

```bash
cd your-project
barbican init                                     # writes .claude/settings.json + .mcp.json + a starter policy
export NUCLEUS_AUTH_SECRET="$(openssl rand -hex 32)"
nucleus-tool-proxy --spec .claude/barbican.podspec.yaml \
  --listen 127.0.0.1:8080 --auth-secret "$NUCLEUS_AUTH_SECRET"
claude                                            # native Bash/Read/Write are blocked; use the nucleus_* tools
```

`barbican init` is idempotent and merges into existing config — it never clobbers
keys it did not write. Edit the generated `.claude/barbican.podspec.yaml` to tighten
the policy. See `examples/quickstart.md` for the manual (plugin-based) path and the
end-to-end verification steps.

## Layout

- `crates/barbican-core` — the framework: `ToolCall`, `Decision`, the `HarnessAdapter`
  and `PolicyBackend` traits, and the v1 impls (`adapter::claude_code`, `backend::nucleus_route`).
- `crates/barbican-cli` — the `barbican` binary: `barbican hook` (the PreToolUse
  decision: stdin → decide → stdout, fail-closed) and `barbican init` (project wiring).
- `plugin/` — the Claude Code plugin (hook + nucleus MCP server + steering skill).
- `config/default.toml` — the tool map (which native tools to route, and to what).
- `packaging/homebrew/` — the Homebrew formula.
- `examples/` — a belt-and-suspenders `settings.json` and an end-to-end `quickstart.md`.

## Status

v1, thin vertical slice: Claude Code ↔ nucleus, Route mode. See `examples/quickstart.md`.

## License

MIT.
