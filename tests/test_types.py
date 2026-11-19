"""Unit tests for agent_telemetry_ebpf.types."""

import time
from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    PolicyEvaluationResult,
    PolicyRule,
    ProbeType,
    ProcessContext,
    SyscallType,
    TelemetryRecord,
)

def test_process_context_roundtrip():
    proc = ProcessContext(
        pid=1234,
        ppid=1,
        uid=501,
        gid=20,
        comm="python3",
        agent_id="agent-007",
        session_id="sess-xyz",
    )
    d = proc.to_dict()
    assert d["pid"] == 1234
    assert d["comm"] == "python3"
    assert d["agent_id"] == "agent-007"

    rebuilt = ProcessContext.from_dict(d)
    assert rebuilt.pid == proc.pid
    assert rebuilt.comm == proc.comm
    assert rebuilt.agent_id == proc.agent_id
    assert rebuilt.session_id == proc.session_id

def test_telemetry_record_digest():
    proc = ProcessContext(pid=999, comm="bash")
    rec = TelemetryRecord(
        event_id="ev-1",
        seq_num=10,
        timestamp_ns=time.perf_counter_ns(),
        syscall=SyscallType.EXECVE,
        probe_type=ProbeType.TRACEPOINT,
        process=proc,
        args={"filename": "/bin/ls", "argv": ["ls", "-la"]},
    )
    assert len(rec.payload_digest) == 64
    assert rec.compute_digest() == rec.payload_digest

def test_telemetry_record_roundtrip():
    proc = ProcessContext(pid=100, comm="agent")
    rec = TelemetryRecord(
        event_id="ev-roundtrip",
        seq_num=42,
        timestamp_ns=1000000,
        syscall=SyscallType.CONNECT,
        probe_type=ProbeType.KPROBE,
        process=proc,
        args={"ip": "8.8.8.8", "port": 53},
        ret_code=0,
        latency_ns=250,
        severity=EventSeverity.LOW,
        action_taken=ActionType.ALLOW,
    )
    d = rec.to_dict()
    rebuilt = TelemetryRecord.from_dict(d)
    assert rebuilt.event_id == rec.event_id
    assert rebuilt.seq_num == rec.seq_num
    assert rebuilt.syscall == SyscallType.CONNECT
    assert rebuilt.args["ip"] == "8.8.8.8"

def test_policy_rule_roundtrip():
    rule = PolicyRule(
        rule_id="TEST-001",
        name="Test Rule",
        description="Testing policy rule schema",
        syscall=SyscallType.OPENAT,
        path_patterns=["/etc/*"],
        severity=EventSeverity.CRITICAL,
        action=ActionType.BLOCK,
        priority=5,
    )
    d = rule.to_dict()
    assert d["rule_id"] == "TEST-001"
    rebuilt = PolicyRule.from_dict(d)
    assert rebuilt.rule_id == rule.rule_id
    assert rebuilt.syscall == SyscallType.OPENAT
    assert rebuilt.action == ActionType.BLOCK
    assert rebuilt.priority == 5

def test_policy_evaluation_result():
    res = PolicyEvaluationResult(
        matched=True,
        rule=None,
        action=ActionType.QUARANTINE,
        reason="Suspicious pattern",
        severity=EventSeverity.HIGH,
        score=0.88,
    )
    d = res.to_dict()
    assert d["matched"] is True
    assert d["action"] == "QUARANTINE"
    assert d["score"] == 0.88
