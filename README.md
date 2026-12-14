# mitmproxy MCP

[![CI](https://github.com/lups2000/mitmproxy-MCP/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/lups2000/mitmproxy-MCP/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-6f42c1.svg)](https://modelcontextprotocol.io/)
[![mitmproxy](https://img.shields.io/badge/mitmproxy-addon--first-orange.svg)](https://github.com/mitmproxy/mitmproxy)

`mitmproxy-mcp-addon` is an MCP server embedded inside [`mitmproxy`](https://github.com/mitmproxy/mitmproxy).

The goal is simple:

> make `mitmproxy` available to agents the way `mitmweb` makes it available to humans

Architecture and rationale live in [docs/design.md](https://github.com/lups2000/mitmproxy-MCP/blob/master/docs/design.md).

The MCP server always runs inside a `mitmproxy`, `mitmweb`, or `mitmdump` process as an
addon. The `mitmproxy-mcp-addon` command only starts one of those tools with the addon
already loaded.

## What It Offers

This MCP gives an agent a live interface over a running `mitmproxy` instance.

Core capabilities:

- inspect captured HTTP flows
- filter, count, and fetch detailed flow data
- mark and comment flows
- intercept, resume, kill, replay, duplicate, revert, delete, and clear flows
- import and export HAR / mitmproxy dump files
- inspect and update mitmproxy runtime options

Important product constraint:

- `mitmproxy` is the source of truth
- this project is **addon-first**
- it is **not** a standalone `stdio` MCP server

## Tool Overview (26 Tools)

### Read / inspect

- `list_captured_flows`: browse redacted flow summaries with filtering, sorting, and pagination
- `get_captured_flow`: inspect one flow in detail, with short body previews
- `get_flow_body`: read a whole request or response body, decompressed and redacted, in pages
- `get_flow_count`: count flows matching the same filters
- `diff_flows`: compare two redacted captured flows field by field
- `list_marked_flows`: show flows that currently have a mitmproxy marker
- `get_intercepted_flows`: show flows that are currently intercepted

### Mark / annotate

- `mark_flow`: add a colored mitmproxy marker to a flow
- `unmark_flow`: remove the current marker
- `comment_flow`: attach or replace a mitmproxy comment
- `mark_flows`: mark every flow matching a filter
- `comment_flows`: comment every flow matching a filter

### Intercept / control

- `set_intercept`: enable or disable interception with a mitmproxy filter expression
- `resume_flow`: resume one intercepted flow
- `resume_all`: resume all intercepted flows
- `kill_flow`: kill one live/intercepted flow

### Options

- `list_options`: discover mitmproxy runtime options
- `get_option`: inspect one option with its current value and metadata
- `set_option`: update one allowed mitmproxy runtime option

### Transfer / mutate

- `import_flows`: load HAR files or mitmproxy dump files into the real mitmproxy view
- `export_flows`: save flows to HAR or mitmproxy dump files
- `duplicate_flow`: create a second real flow without sending traffic
- `replay_flow`: replay the current real flow through mitmproxy
- `revert_flow`: revert a modified flow to its backup state
- `delete_flow`: remove one flow from mitmproxy
- `clear_captured_flows`: remove all flows from mitmproxy

### Filters

`list_captured_flows`, `get_flow_count`, `mark_flows`, and `comment_flows` accept a
[mitmproxy filter expression](https://docs.mitmproxy.org/stable/concepts/filters/),
the same syntax as the mitmproxy UI's search. For example:

- `~u example`: "example" anywhere in the URL
- `~d example.com & ~c 500`: server errors from example.com and its subdomains
- `~m POST & ~bq password`: POST requests with "password" in the body
- `!~t image`: everything except images

## Quick Start

You need [`uv`](https://docs.astral.sh/uv/getting-started/installation/) (`brew install uv`
or `curl -LsSf https://astral.sh/uv/install.sh | sh`).

Try it without installing:

```bash
uvx mitmproxy-mcp-addon
```

Or install it once and keep the `mitmproxy-mcp-addon` command:

```bash
uv tool install mitmproxy-mcp-addon      # or: pipx install mitmproxy-mcp-addon
```

Then connect your agent, for example Claude Code:

```bash
claude mcp add --transport http mitmproxy-mcp http://127.0.0.1:8000/mcp
```

Point your app, browser, or `curl` at the proxy on `127.0.0.1:8080`. For HTTPS, trust
mitmproxy's CA certificate as described in the
[mitmproxy certificate docs](https://docs.mitmproxy.org/stable/concepts/certificates/).

### Choose a mitmproxy tool

```bash
mitmproxy-mcp-addon web     # mitmweb, the browser UI (default)
mitmproxy-mcp-addon dump    # mitmdump, no UI
mitmproxy-mcp-addon tui     # mitmproxy console UI (macOS, Linux, or WSL)
```

Everything after the command goes to the tool unchanged, so the usual mitmproxy options work:

```bash
mitmproxy-mcp-addon dump -p 9090 -w traffic.mitm
mitmproxy-mcp-addon web --set mcp_port=8100
```

Run `mitmproxy-mcp-addon --help` for the launcher's options, or
`mitmproxy-mcp-addon dump --help` for the tool's own options.

In `web` and `tui` mode, agents see every flow mitmproxy holds, the same as the UI.
mitmdump doesn't keep flows in memory by itself, so under mitmdump the addon keeps the
newest `MITMPROXY_MCP_MAX_FLOWS` flows (default 5000) and drops older ones. Memory stays
flat even if mitmdump runs for a long time. To keep the full history, also pass
`-w traffic.mitm` and load the part you need with `import_flows`.

### Use your own mitmproxy installation

If mitmproxy is installed with pip in a Python environment where you can also install
`mitmproxy-mcp-addon`, load the addon with `-s`:

```bash
pip install mitmproxy-mcp-addon
mitmdump -s "$(mitmproxy-mcp-addon addon-path)"
```

This doesn't work with the Homebrew formula or the standalone mitmproxy binaries,
because they ship their own Python environment where the addon's dependencies can't
be installed.

### Run from a clone

For development, or to try the latest unreleased code:

```bash
git clone https://github.com/lups2000/mitmproxy-MCP
cd mitmproxy-MCP
uv sync
uv run mitmproxy-mcp-addon web
```

`.venv/bin/mitmweb -s addon.py` (or `mitmdump`, `mitmproxy`) still works from the clone too.

To run the latest code from GitHub without cloning:

```bash
uvx --from git+https://github.com/lups2000/mitmproxy-MCP mitmproxy-mcp-addon
```

Default endpoints:

- proxy: `127.0.0.1:8080`
- mitmweb: `http://127.0.0.1:8081`
- MCP streamable HTTP: `http://127.0.0.1:8000/mcp`
- MCP SSE: `http://127.0.0.1:8000/sse`

## Connect A Client

Supported transports:

- `streamable-http` (recommended)
- `sse`

Not supported:

- standalone `stdio`

### OpenCode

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

For SSE, replace the URL with `http://127.0.0.1:8000/sse`.

### Claude Code

```bash
claude mcp add --transport http mitmproxy-mcp http://127.0.0.1:8000/mcp
```

For SSE:

```bash
claude mcp add --transport sse mitmproxy-mcp http://127.0.0.1:8000/sse
```

### Codex

```bash
codex mcp add mitmproxy-mcp --url http://127.0.0.1:8000/mcp
```

Verify:

```bash
codex mcp list
```

### VS Code (Copilot)

Create `.vscode/mcp.json` in your workspace:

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

Then in VS Code:

- run `MCP: List Servers` from the Command Palette to confirm the server is detected
- open Copilot Chat / Agent mode and use the `mitmproxyMcp` tools

For SSE, change:

```json
"type": "sse",
"url": "http://127.0.0.1:8000/sse"
```

### Cursor

Create `.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` for a global setup:

```json
{
  "mcpServers": {
    "mitmproxy-mcp": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Then verify from Cursor's CLI:

```bash
cursor-agent mcp list
```

For SSE, use:

```json
{
  "mcpServers": {
    "mitmproxy-mcp": {
      "transport": "sse",
      "url": "http://127.0.0.1:8000/sse"
    }
  }
}
```

## Configuration

Hosts and ports are regular mitmproxy options, so pass them on the command line:

- proxy: `-p 9090`, or `--listen-host` and `--mode` as in plain mitmproxy
- mitmweb UI: `--set web_port=8082`
- MCP server: `--set mcp_host=127.0.0.1`, `--set mcp_port=8100`, `--set mcp_transport=sse`

```bash
mitmproxy-mcp-addon web -p 9090 --set web_port=8082 --set mcp_port=8100
```

The remaining settings are environment variables, for example
`MITMPROXY_MCP_MAX_FLOWS=10000 mitmproxy-mcp-addon dump`.

- `MITMPROXY_MCP_MAX_FLOWS`: flows kept under mitmdump (default 5000). No effect in mitmweb or the console UI, which keep every flow
- `MITMPROXY_MCP_BODY_PREVIEW_LIMIT`: characters of each body included in flow details (default 200)

Redaction settings (all default to `true`):

- `MITMPROXY_MCP_REDACTION_ENABLED`
- `MITMPROXY_MCP_REDACT_HEADERS`
- `MITMPROXY_MCP_REDACT_QUERY_PARAMS`
- `MITMPROXY_MCP_REDACT_BODY_PREVIEWS`: applies to `get_flow_body` as well as previews

## Privacy

The MCP read model is redacted by default.

Current redaction includes:

- sensitive headers, such as `Authorization` and `Cookie`
- sensitive query parameters, such as `token` and `api_key`
- secret-like fields, such as `password` and `token`, in JSON and form-encoded bodies, both in
  previews and in `get_flow_body`. The whole body is redacted before it's cut into a preview or
  pages, so secrets can't leak at a cut

Other body formats, such as XML or multipart uploads, aren't redacted.

Redaction keeps secrets out of what the agent reads, but it isn't a security boundary.
Filters run on the real flows, so an agent can test whether a header or body matches a
guessed value, and `export_flows` writes unredacted flows to disk. Don't rely on
redaction against an agent you don't trust.

## Option Safety

`set_option` intentionally currently blocks these higher-risk options:

- `mode`
- `listen_host`
- `listen_port`
- `ssl_insecure`
- `ssl_verify_upstream_trusted_ca`
- `ssl_verify_upstream_trusted_confdir`
- `client_certs`
- `certs`
- `cert_passphrase`
- `confdir`
- `allow_hosts`
- `ignore_hosts`
- `scripts` (it would load and run arbitrary Python files)
