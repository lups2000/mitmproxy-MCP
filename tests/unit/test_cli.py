import importlib.util

import pytest
from mitmproxy.tools import main as mitmproxy_main

from mitmproxy_mcp_addon import cli


@pytest.fixture
def tool_calls(monkeypatch):
    calls = []
    for tool in cli.TOOL_ENTRY_POINTS.values():
        monkeypatch.setattr(mitmproxy_main, tool, lambda args, tool=tool: calls.append((tool, args)))
    return calls


@pytest.mark.parametrize(
    ("argv", "expected_tool", "expected_args"),
    [
        (["web"], "mitmweb", []),
        (["dump", "-p", "9090", "-w", "traffic.mitm"], "mitmdump", ["-p", "9090", "-w", "traffic.mitm"]),
        (["tui", "--set", "mcp_port=8100"], "mitmproxy", ["--set", "mcp_port=8100"]),
        # No command means mitmweb, and options without a command go to it.
        ([], "mitmweb", []),
        (["-p", "9090"], "mitmweb", ["-p", "9090"]),
        # --help after a command belongs to the tool, not to the launcher.
        (["dump", "--help"], "mitmdump", ["--help"]),
    ],
)
def test_commands_start_matching_tool_with_addon_first(tool_calls, argv, expected_tool, expected_args):
    assert cli.main(argv) == 0
    assert tool_calls == [(expected_tool, ["-s", str(cli.ADDON_SCRIPT), *expected_args])]


def test_unknown_command_prints_usage_and_fails(tool_calls, capsys):
    assert cli.main(["wbe"]) == 2
    assert tool_calls == []
    assert "unknown command 'wbe'" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["-h", "--help", "help"])
def test_help_prints_usage_without_starting_a_tool(tool_calls, capsys, flag):
    assert cli.main([flag]) == 0
    assert tool_calls == []
    assert "usage: mitmproxy-mcp-addon" in capsys.readouterr().out


def test_version_reports_package_and_mitmproxy(capsys):
    assert cli.main(["--version"]) == 0
    output = capsys.readouterr().out
    assert output.startswith("mitmproxy-mcp-addon ")
    assert "(mitmproxy " in output


def test_addon_path_prints_loadable_script(capsys):
    assert cli.main(["addon-path"]) == 0
    printed_path = capsys.readouterr().out.strip()
    assert printed_path == str(cli.ADDON_SCRIPT)

    # Load it the way mitmproxy's -s does: as a standalone file, not as a package module.
    spec = importlib.util.spec_from_file_location("__mitmproxy_script__.test", printed_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert len(module.addons) == 1
