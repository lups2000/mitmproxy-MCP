# mitmproxy MCP

[![CI](https://github.com/lups2000/mitmproxy-MCP/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/lups2000/mitmproxy-MCP/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-6f42c1.svg)](https://modelcontextprotocol.io/)
[![mitmproxy](https://img.shields.io/badge/mitmproxy-addon--first-orange.svg)](https://github.com/mitmproxy/mitmproxy)

`mitmproxy-mcp-addon` is an MCP server embedded inside [`mitmproxy`](https://github.com/mitmproxy/mitmproxy).
It lets AI agents inspect and control live HTTP traffic in the same session you're looking at.

> make `mitmproxy` available to agents the way `mitmweb` makes it available to humans

- **mitmproxy is the source of truth.** When an agent marks, comments, intercepts, or replays a
  flow, it changes the real flow, and you see it in mitmweb or the console UI.
- **Addon-first.** The MCP server always runs inside a `mitmproxy`, `mitmweb`, or `mitmdump`
  process. The `mitmproxy-mcp-addon` command only starts one of them with the addon loaded.
- **Not a standalone `stdio` server.** Agents connect over HTTP to the running mitmproxy.

Architecture and rationale: [docs/design.md](https://github.com/lups2000/mitmproxy-MCP/blob/master/docs/design.md).

## Quick start

1. Install [`uv`](https://docs.astral.sh/uv/getting-started/installation/):
   `brew install uv` or `curl -LsSf https://astral.sh/uv/install.sh | sh`.
2. Start mitmproxy with the MCP built in. Try it without installing:

   ```bash
   uvx mitmproxy-mcp-addon
   ```

   Or install the command once with `uv tool install mitmproxy-mcp-addon` (or
   `pipx install mitmproxy-mcp-addon`). Then pick the mitmproxy tool you want:

   ```bash
   mitmproxy-mcp-addon web     # mitmweb, the browser UI (default)
   mitmproxy-mcp-addon dump    # mitmdump, no UI
   mitmproxy-mcp-addon tui     # mitmproxy console UI (macOS, Linux, or WSL)
   ```

   With `uvx`, put `uvx` in front: `uvx mitmproxy-mcp-addon dump`. Everything after the command
   goes to the tool unchanged, so the usual mitmproxy options work:

   ```bash
   mitmproxy-mcp-addon dump -p 9090 -w traffic.mitm
   mitmproxy-mcp-addon web --set mcp_port=8100
   ```

   Run `mitmproxy-mcp-addon --help` for the launcher's options, or
   `mitmproxy-mcp-addon dump --help` for the tool's own options.

3. Connect your agent, for example Claude Code (other clients are [below](#connect-your-agent)):

   ```bash
   claude mcp add --transport http mitmproxy-mcp http://127.0.0.1:8000/mcp
   ```

4. Point your app, browser, or `curl` at the proxy on `127.0.0.1:8080`. For HTTPS, trust
   mitmproxy's CA certificate as described in the
   [mitmproxy certificate docs](https://docs.mitmproxy.org/stable/concepts/certificates/).

Default endpoints:

| | Address |
|---|---|
| Proxy | `127.0.0.1:8080` |
| mitmweb | `http://127.0.0.1:8081` |
| MCP | `http://127.0.0.1:8000/mcp` |
| MCP with `--set mcp_transport=sse` | `http://127.0.0.1:8000/sse` |

## What agents can do

- inspect captured HTTP flows, and read whole request and response bodies
- filter, sort, count, and compare flows
- mark and comment flows, one at a time or every flow matching a filter
- intercept, resume, kill, replay, duplicate, revert, delete, and clear flows
- import and export HAR and mitmproxy dump files
- inspect and update mitmproxy runtime options

For example, you can ask:

- "Which requests failed, and why?"
- "Which 5 requests were the slowest?"
- "Mark every request to example.com that returned an error red."
- "Show me the JSON the login endpoint returned."
- ...

## Tools (26)

**Read and inspect**

| Tool | What it does |
|---|---|
| `list_captured_flows` | browse redacted flow summaries with filtering, sorting, and pagination |
| `get_captured_flow` | inspect one flow in detail, with short body previews |
| `get_flow_body` | read a whole request or response body, decompressed and redacted, in pages |
| `get_flow_count` | count flows matching the same filters |
| `diff_flows` | compare two redacted flows field by field |
| `list_marked_flows` | show flows that currently have a mitmproxy marker |
| `get_intercepted_flows` | show flows that are currently intercepted |

**Mark and annotate**

| Tool | What it does |
|---|---|
| `mark_flow` | add a colored mitmproxy marker to a flow |
| `unmark_flow` | remove the current marker |
| `comment_flow` | attach or replace a mitmproxy comment |
| `mark_flows` | mark every flow matching a filter |
| `comment_flows` | comment every flow matching a filter |

**Intercept and control**

| Tool | What it does |
|---|---|
| `set_intercept` | enable or disable interception with a mitmproxy filter expression |
| `resume_flow` | resume one intercepted flow |
| `resume_all` | resume all intercepted flows |
| `kill_flow` | kill one live or intercepted flow |

**Options**

| Tool | What it does |
|---|---|
| `list_options` | discover mitmproxy runtime options |
| `get_option` | inspect one option with its current value and metadata |
| `set_option` | update one allowed mitmproxy runtime option (see [option safety](#option-safety)) |

**Transfer and change**

| Tool | What it does |
|---|---|
| `import_flows` | load HAR or mitmproxy dump files into the real mitmproxy view |
| `export_flows` | save flows to HAR or mitmproxy dump files |
| `duplicate_flow` | create a second real flow without sending traffic |
| `replay_flow` | send a flow's request again through mitmproxy |
| `revert_flow` | revert a modified flow to its backup state |
| `delete_flow` | remove one flow from mitmproxy |
| `clear_captured_flows` | remove all flows from mitmproxy |

### Filters

`list_captured_flows`, `get_flow_count`, `mark_flows`, and `comment_flows` accept a
[mitmproxy filter expression](https://docs.mitmproxy.org/stable/concepts/filters/),
the same syntax as the mitmproxy UI's search:

| Filter | Matches |
|---|---|
| `~u example` | "example" anywhere in the URL |
| `~d example.com & ~c 500` | server errors from example.com and its subdomains |
| `~m POST & ~bq password` | POST requests with "password" in the body |
| `!~t image` | everything except images |

## Other ways to install

### Use your own mitmproxy installation

If mitmproxy is installed with pip in a Python environment where you can also install
`mitmproxy-mcp-addon`, load the addon with `-s`:

```bash
pip install mitmproxy-mcp-addon
mitmdump -s "$(mitmproxy-mcp-addon addon-path)"
```

This doesn't work with the Homebrew formula or the standalone mitmproxy binaries, because they
ship their own Python environment where the addon's dependencies can't be installed.

### Run unreleased code

From a clone, for development:

```bash
git clone https://github.com/lups2000/mitmproxy-MCP
cd mitmproxy-MCP
uv sync
uv run mitmproxy-mcp-addon web
```

`.venv/bin/mitmweb -s addon.py` (or `mitmdump`, `mitmproxy`) works from the clone too.

From GitHub, without cloning:

```bash
uvx --from git+https://github.com/lups2000/mitmproxy-MCP mitmproxy-mcp-addon
```

## Connect your agent

The MCP server runs one transport: `streamable-http` at `http://127.0.0.1:8000/mcp` (the default,
recommended) or `sse` at `http://127.0.0.1:8000/sse` when started with `--set mcp_transport=sse`.
Standalone `stdio` isn't supported.

**Claude Code**

```bash
claude mcp add --transport http mitmproxy-mcp http://127.0.0.1:8000/mcp
```

For SSE: `claude mcp add --transport sse mitmproxy-mcp http://127.0.0.1:8000/sse`

**Codex**

```bash
codex mcp add mitmproxy-mcp --url http://127.0.0.1:8000/mcp
codex mcp list    # verify
```

**Cursor**: create `.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` for a global setup:

```json
{
  "mcpServers": {
    "mitmproxy-mcp": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Verify with `cursor-agent mcp list`. For SSE, add `"transport": "sse"` and use the `/sse` URL.

**VS Code (Copilot)**: create `.vscode/mcp.json` in your workspace:

```json
{
  "servers": {
    "mitmproxyMcp": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Run `MCP: List Servers` from the Command Palette to confirm the server is detected, then use
the `mitmproxyMcp` tools in Copilot Chat or Agent mode. For SSE, set `"type": "sse"` and use the
`/sse` URL.

**OpenCode**

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "mitmproxy-mcp": {
      "type": "remote",
      "url": "http://127.0.0.1:8000/mcp",
      "enabled": true
    }
  }
}
```

For SSE, use the `/sse` URL.

## Configuration

Hosts and ports are regular mitmproxy options, so pass them on the command line:

| What | Option |
|---|---|
| Proxy | `-p 9090`, or `--listen-host` and `--mode` as in plain mitmproxy |
| mitmweb UI | `--set web_port=8082` |
| MCP server | `--set mcp_host=127.0.0.1`, `--set mcp_port=8100`, `--set mcp_transport=sse` |

```bash
mitmproxy-mcp-addon web -p 9090 --set web_port=8082 --set mcp_port=8100
```

The remaining settings are environment variables, for example
`MITMPROXY_MCP_MAX_FLOWS=10000 mitmproxy-mcp-addon dump`:

| Variable | Default | Effect |
|---|---|---|
| `MITMPROXY_MCP_MAX_FLOWS` | `5000` | flows kept under mitmdump; no effect in mitmweb or the console UI, which keep every flow |
| `MITMPROXY_MCP_BODY_PREVIEW_LIMIT` | `200` | characters of each body included in flow details |
| `MITMPROXY_MCP_REDACTION_ENABLED` | `true` | turns all redaction on or off |
| `MITMPROXY_MCP_REDACT_HEADERS` | `true` | redact sensitive headers |
| `MITMPROXY_MCP_REDACT_QUERY_PARAMS` | `true` | redact sensitive query parameters |
| `MITMPROXY_MCP_REDACT_BODY_PREVIEWS` | `true` | redact bodies, in previews and in `get_flow_body` |

**How many flows agents see.** In `web` and `tui` mode, agents see every flow mitmproxy holds,
the same as the UI. mitmdump doesn't keep flows in memory by itself, so under mitmdump the
addon keeps the newest `MITMPROXY_MCP_MAX_FLOWS` flows (default 5000) and drops older ones.
Memory stays flat even if mitmdump runs for a long time. To keep the full history, also pass
`-w traffic.mitm` and load the part you need with `import_flows`.

## Privacy and safety

### Redaction

What agents read is redacted by default:

- sensitive headers, such as `Authorization` and `Cookie`
- sensitive query parameters, such as `token` and `api_key`
- secret-like fields, such as `password` and `token`, in JSON and form-encoded bodies, both in
  previews and in `get_flow_body`. The whole body is redacted before it's cut into a preview or
  pages, so secrets can't leak at a cut

Other body formats, such as XML or multipart uploads, aren't redacted.

Redaction keeps secrets out of what the agent reads, but it isn't a security boundary. Filters
run on the real flows, so an agent can test whether a header or body matches a guessed value,
and `export_flows` writes unredacted flows to disk. Don't rely on redaction against an agent you
don't trust.

### Option safety

`set_option` blocks these higher-risk options: `mode`, `listen_host`, `listen_port`,
`ssl_insecure`, `ssl_verify_upstream_trusted_ca`, `ssl_verify_upstream_trusted_confdir`,
`client_certs`, `certs`, `cert_passphrase`, `confdir`, `allow_hosts`, `ignore_hosts`, and
`scripts` (it would load and run arbitrary Python files).
