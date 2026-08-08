# Homebrew formula for barbican.
#
# Tap install:
#   brew install coproduct-opensource/tap/barbican
#
# barbican is the enforcement half (the Claude Code PreToolUse hook + `barbican
# init`). It needs the nucleus binaries (`nucleus-tool-proxy`, `nucleus-mcp`) on
# PATH to actually adjudicate calls — see the caveat below.
class Barbican < Formula
  desc "Non-bypassable mediation for AI-agent tool calls, at the harness boundary"
  homepage "https://github.com/coproduct-opensource/barbican"
  license "MIT"
  head "https://github.com/coproduct-opensource/barbican.git", branch: "main"

  # Release builds: point url/sha256 at a tagged source tarball. Until the first
  # tag, install with `brew install --HEAD coproduct-opensource/tap/barbican`.
  url "https://github.com/coproduct-opensource/barbican/archive/refs/tags/v0.1.0.tar.gz"
  version "0.1.0"
  sha256 :no_check

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/barbican-cli")
  end

  def caveats
    <<~EOS
      barbican is the enforcement layer. To adjudicate calls it needs the nucleus
      policy kernel and MCP server on PATH:

        nucleus-tool-proxy   the policy kernel (proven complete-mediation + IFC)
        nucleus-mcp          surfaces the mediated nucleus_* tools to Claude Code

      Install them from the nucleus tap (or build the nucleus repo):

        brew install coproduct-opensource/tap/nucleus

      Then wire a project and start the kernel:

        cd your-project
        barbican init
        export NUCLEUS_AUTH_SECRET="$(openssl rand -hex 32)"
        nucleus-tool-proxy --spec .claude/barbican.podspec.yaml \\
          --listen 127.0.0.1:8080 --auth-secret "$NUCLEUS_AUTH_SECRET"
        claude   # native Bash/Read/Write are blocked; use the nucleus_* tools
    EOS
  end

  test do
    assert_match "barbican #{version}", shell_output("#{bin}/barbican version")
    # The hook denies a native tool and names its mediated replacement.
    out = pipe_output(
      "#{bin}/barbican hook",
      %({"tool_name":"Bash","tool_input":{"command":"echo hi"},"session_id":"t","cwd":"/tmp"}),
    )
    assert_match "\"permissionDecision\":\"deny\"", out
    assert_match "nucleus_run", out
  end
end
