---
name: route-through-nucleus
description: Use the mediated nucleus_* tools for all file, command, and network actions. The built-in Bash/Read/Write/Edit/WebFetch/Glob/Grep tools are blocked by barbican and will be denied.
---

# Route every action through nucleus

This environment is governed by **barbican**: the built-in tools are intercepted
and **denied** so nothing bypasses the nucleus policy kernel. Use the mediated
`nucleus_*` tools instead — they run through the sandbox, are policy-checked,
audited, and information-flow tracked.

| Instead of the built-in… | …call |
|---|---|
| `Bash` | `nucleus_run` (array args, e.g. `["cargo","test"]` — not a shell string) |
| `Read` | `nucleus_read` |
| `Write` | `nucleus_write` |
| `Edit` / `MultiEdit` | `nucleus_read` then `nucleus_write` |
| `WebFetch` | `nucleus_web_fetch` |
| `WebSearch` | `nucleus_web_search` |
| `Glob` | `nucleus_glob` |
| `Grep` | `nucleus_grep` |

Notes:
- `nucleus_run` takes **array `args`**, never a shell string — this prevents shell injection.
- If a `nucleus_*` call is denied, that is the policy speaking. Do not try to route
  around it with a built-in tool — it will be blocked too. Read the denial reason;
  it names the missing capability or the flow that was refused.
- This is steering only. Even if you ignore it, the barbican hook enforces it: the
  built-in tools will not execute.
