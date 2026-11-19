"""Unit tests for agent_telemetry_ebpf.containment."""

from agent_telemetry_ebpf.containment import ContainmentEngine
from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    ProcessContext,
    SyscallType,
    TelemetryRecord,
)

def make_test_record(pid: int = 200, agent_id: str = "agent-x") -> TelemetryRecord:
    proc = ProcessContext(pid=pid, comm="runner", agent_id=agent_id)
    return TelemetryRecord(
        event_id="ev-c1",
        seq_num=1,
        timestamp_ns=100,
        syscall=SyscallType.CONNECT,
        probe_type=None,
        process=proc,
        args={"ip": "169.254.169.254", "port": 80},
    )

def test_containment_lifecycle():
    engine = ContainmentEngine()
    rec = make_test_record(pid=1001, agent_id="agent-01")

    # Initial state
    assert not engine.is_pid_quarantined(1001)
    assert not engine.is_pid_frozen(1001)
    assert not engine.is_pid_terminated(1001)
    assert not engine.is_agent_tripped("agent-01")
    assert not engine.should_suppress_execution(1001, "agent-01")

    # Execute quarantine
    act1 = engine.execute_action(rec, ActionType.QUARANTINE, "Suspicious behavior", "RULE-1")
    assert act1.action == ActionType.QUARANTINE
    assert engine.is_pid_quarantined(1001)
    assert engine.should_suppress_execution(1001, "agent-01")

    # Lift quarantine
    assert engine.unquarantine(1001) is True
    assert not engine.is_pid_quarantined(1001)

    # Execute freeze
    engine.execute_action(rec, ActionType.FREEZE, "Investigation pending", "RULE-2")
    assert engine.is_pid_frozen(1001)
    assert engine.unfreeze(1001) is True
    assert not engine.is_pid_frozen(1001)

    # Execute terminate PID & trip agent circuit breaker
    engine.execute_action(rec, ActionType.TERMINATE_PID, "Critical egress attack", "RULE-NET-001")
    assert engine.is_pid_terminated(1001)
    assert engine.is_agent_tripped("agent-01")
    assert engine.should_suppress_execution(1001, "agent-01")
    # Even with other PIDs, agent circuit breaker trips execution
    assert engine.should_suppress_execution(2002, "agent-01")

    # Reset circuit breaker
    assert engine.reset_circuit_breaker("agent-01") is True
    assert not engine.is_agent_tripped("agent-01")

def test_containment_status_and_history():
    engine = ContainmentEngine()
    rec = make_test_record(pid=500, agent_id="agent-y")
    engine.execute_action(rec, ActionType.LOG, "Logging event")
    engine.execute_action(rec, ActionType.BLOCK, "Blocked call")

    status = engine.get_status()
    assert status["total_containment_interventions"] == 2
    history = engine.get_history()
    assert len(history) == 2
    assert history[1].action == ActionType.BLOCK
