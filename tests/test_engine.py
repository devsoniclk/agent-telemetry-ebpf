"""Unit tests for agent_telemetry_ebpf.engine."""

from agent_telemetry_ebpf.engine import TelemetryEngine
from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    ProcessContext,
    SyscallType,
)

def test_engine_benign_syscall():
    engine = TelemetryEngine()
    proc = ProcessContext(pid=1001, comm="node", agent_id="agent-01")

    rec = engine.record_syscall(
        SyscallType.OPENAT,
        proc,
        {"pathname": "/app/src/index.js", "flags": 0},
    )
    assert rec.action_taken == ActionType.ALLOW
    assert rec.severity == EventSeverity.INFO
    assert rec.rule_matched is None

    # Check metrics
    metrics = engine.get_metrics()
    assert metrics["total_events_processed"] == 1
    assert metrics["dropped_events"] == 0
    assert metrics["audit_chain_length"] == 1

def test_engine_policy_violation_and_suppression():
    engine = TelemetryEngine()
    proc = ProcessContext(pid=2002, comm="python3", agent_id="rogue-agent")

    # Cloud metadata egress -> CRITICAL -> TERMINATE_PID
    rec1 = engine.record_syscall(
        SyscallType.CONNECT,
        proc,
        {"ip": "169.254.169.254", "port": 80},
    )
    assert rec1.action_taken == ActionType.TERMINATE_PID
    assert rec1.severity == EventSeverity.CRITICAL
    assert rec1.rule_matched == "RULE-NET-001"
    assert engine.containment.is_pid_terminated(2002)

    # Subsequent syscall from terminated PID should be automatically suppressed
    rec2 = engine.record_syscall(
        SyscallType.OPENAT,
        proc,
        {"pathname": "/tmp/anything", "flags": 0},
    )
    assert rec2.action_taken == ActionType.BLOCK
    assert rec2.rule_matched == "CONTAINMENT-ACTIVE-SUPPRESSION"

def test_engine_query_events():
    engine = TelemetryEngine()
    proc1 = ProcessContext(pid=10, agent_id="agent-a")
    proc2 = ProcessContext(pid=20, agent_id="agent-b")

    engine.record_syscall(SyscallType.OPENAT, proc1, {"pathname": "/a"})
    engine.record_syscall(SyscallType.CONNECT, proc2, {"ip": "1.1.1.1", "port": 53})
    engine.record_syscall(SyscallType.OPENAT, proc2, {"pathname": "/b"})

    # Filter by pid=20
    events_p20 = engine.query_events(pid=20)
    assert len(events_p20) == 2

    # Filter by syscall=SyscallType.CONNECT
    events_conn = engine.query_events(syscall=SyscallType.CONNECT)
    assert len(events_conn) == 1
    assert events_conn[0].process.pid == 20

def test_engine_probe_attachment():
    engine = TelemetryEngine()
    probe = engine.attach_probe(SyscallType.EXECVE, target_pid=555)
    assert probe.target_pid == 555
    assert len(engine.list_probes()) == 1
    assert engine.detach_probe(probe.probe_id) is True
    assert len(engine.list_probes()) == 0

def test_engine_manual_containment():
    engine = TelemetryEngine()
    rec = engine.enforce_containment(999, ActionType.QUARANTINE, "Admin manual quarantine", "agent-z")
    assert rec.action == ActionType.QUARANTINE
    assert engine.containment.is_pid_quarantined(999)

def test_engine_audit_report():
    engine = TelemetryEngine()
    proc = ProcessContext(pid=50, comm="test")
    engine.record_syscall(SyscallType.OPENAT, proc, {"pathname": "/sample"})
    report = engine.generate_audit_report()
    assert report["ringbuffer"]["total_written"] == 1
    assert report["audit_ledger"]["chain_valid"] is True
    assert len(report["audit_ledger"]["merkle_root"]) == 64
