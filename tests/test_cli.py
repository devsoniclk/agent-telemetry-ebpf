"""Unit tests for agent_telemetry_ebpf.cli."""

import pytest
from agent_telemetry_ebpf.cli import main

def test_cli_help(capsys):
    ret = main([])
    assert ret == 0
    captured = capsys.readouterr()
    assert "agent-telemetry-ebpf" in captured.out

def test_cli_status(capsys):
    ret = main(["status"])
    assert ret == 0
    captured = capsys.readouterr()
    assert "Runtime Status" in captured.out

def test_cli_policy(capsys):
    ret = main(["policy"])
    assert ret == 0
    captured = capsys.readouterr()
    assert "Active Security Policies" in captured.out
    assert "RULE-NET-001" in captured.out

def test_cli_trace(capsys):
    ret = main(["trace", "--limit", "5"])
    assert ret == 0
    captured = capsys.readouterr()
    assert "Showing last" in captured.out

def test_cli_contain(capsys):
    ret = main(["contain", "--pid", "888", "--action", "FREEZE", "--reason", "CLI Freeze test"])
    assert ret == 0
    captured = capsys.readouterr()
    assert "Containment executed" in captured.out
    assert "FREEZE" in captured.out

def test_cli_benchmark(capsys):
    ret = main(["benchmark", "--count", "100"])
    assert ret == 0
    captured = capsys.readouterr()
    assert "Throughput" in captured.out
