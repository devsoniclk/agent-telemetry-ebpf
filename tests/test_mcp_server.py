import json
"""Unit tests for agent_telemetry_ebpf.mcp_server."""

import pytest
from agent_telemetry_ebpf.mcp_server import MCPServer
from agent_telemetry_ebpf.types import ActionType

def test_mcp_tool_definitions():
    server = MCPServer()
    tools = server.get_tool_definitions()
    tool_names = [t["name"] for t in tools]
    assert "telemetry_probe_status" in tool_names
    assert "telemetry_attach_probe" in tool_names
    assert "telemetry_query_events" in tool_names
    assert "telemetry_evaluate_policy" in tool_names
    assert "telemetry_enforce_containment" in tool_names
    assert "telemetry_generate_audit_report" in tool_names

def test_mcp_handle_calls():
    server = MCPServer()

    # 1. Probe status
    status = server.handle_call("telemetry_probe_status", {})
    assert "active_probes" in status
    assert "metrics" in status

    # 2. Attach probe
    attach = server.handle_call("telemetry_attach_probe", {"syscall": "execve", "target_pid": 1234})
    assert attach["success"] is True
    assert attach["syscall"] == "execve"

    # 3. Evaluate policy
    eval_res = server.handle_call(
        "telemetry_evaluate_policy",
        {"syscall": "connect", "args": {"ip": "169.254.169.254", "port": 80}}
    )
    assert eval_res["matched"] is True
    assert eval_res["action"] == "TERMINATE_PID"

    # 4. Enforce containment
    contain_res = server.handle_call(
        "telemetry_enforce_containment",
        {"pid": 777, "action": "QUARANTINE", "reason": "Test intervention"}
    )
    assert contain_res["action"] == "QUARANTINE"

    # 5. Query events
    query_res = server.handle_call("telemetry_query_events", {"limit": 10})
    assert "events" in query_res

    # 6. Audit report
    audit_res = server.handle_call("telemetry_generate_audit_report", {})
    assert "audit_ledger" in audit_res

    # 7. Unknown tool error
    with pytest.raises(ValueError, match="Unknown MCP tool"):
        server.handle_call("unknown_tool", {})

import io

def test_mcp_stdio_loop(monkeypatch, capsys):
    server = MCPServer()
    input_data = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n" +
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n" +
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "telemetry_probe_status", "arguments": {}}}) + "\n" +
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "unknown/method"}) + "\n"
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(input_data))
    server.run_stdio()

    captured = capsys.readouterr()
    lines = [json.loads(line) for line in captured.out.strip().split("\n") if line.strip()]
    assert len(lines) == 4
    assert lines[0]["id"] == 1
    assert lines[0]["result"]["serverInfo"]["name"] == "agent-telemetry-ebpf"
    assert lines[1]["id"] == 2
    assert "tools" in lines[1]["result"]
    assert lines[2]["id"] == 3
    assert lines[3]["id"] == 4
    assert "error" in lines[3]
