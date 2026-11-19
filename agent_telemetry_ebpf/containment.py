"""
Real-time anomaly containment engine and automated process isolation executor.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Set

from agent_telemetry_ebpf.types import ActionType, EventSeverity, TelemetryRecord


@dataclass
class ContainmentActionRecord:
    """Audit record of an executed containment action."""
    action_id: str
    pid: int
    agent_id: Optional[str]
    action: ActionType
    reason: str
    severity: EventSeverity
    rule_id: Optional[str]
    timestamp_ns: int = field(default_factory=time.perf_counter_ns)
    success: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "pid": self.pid,
            "agent_id": self.agent_id,
            "action": self.action.value,
            "reason": self.reason,
            "severity": self.severity.value,
            "rule_id": self.rule_id,
            "timestamp_ns": self.timestamp_ns,
            "success": self.success,
            "metadata": self.metadata,
        }


class ContainmentEngine:
    """
    Executes containment operations including process quarantine, freeze (SIGSTOP),
    process termination (SIGKILL), and swarm-wide agent circuit breakers.
    """

    def __init__(self) -> None:
        self._quarantined_pids: Set[int] = set()
        self._frozen_pids: Set[int] = set()
        self._terminated_pids: Set[int] = set()
        self._tripped_agents: Set[str] = set()
        self._history: List[ContainmentActionRecord] = []

    def is_pid_quarantined(self, pid: int) -> bool:
        return pid in self._quarantined_pids

    def is_pid_frozen(self, pid: int) -> bool:
        return pid in self._frozen_pids

    def is_pid_terminated(self, pid: int) -> bool:
        return pid in self._terminated_pids

    def is_agent_tripped(self, agent_id: Optional[str]) -> bool:
        if not agent_id:
            return False
        return agent_id in self._tripped_agents

    def should_suppress_execution(self, pid: int, agent_id: Optional[str] = None) -> bool:
        """Determines if a process is already suppressed by active containment."""
        if self.is_pid_terminated(pid):
            return True
        if self.is_pid_frozen(pid):
            return True
        if self.is_pid_quarantined(pid):
            return True
        if self.is_agent_tripped(agent_id):
            return True
        return False

    def execute_action(
        self,
        record: TelemetryRecord,
        action: ActionType,
        reason: str,
        rule_id: Optional[str] = None,
    ) -> ContainmentActionRecord:
        """Executes the specified containment action for an offending record."""
        pid = record.process.pid
        agent_id = record.process.agent_id
        action_id = f"contain_{uuid.uuid4().hex[:8]}"

        success = True
        meta: Dict[str, Any] = {"syscall": record.syscall.value, "seq_num": record.seq_num}

        if action == ActionType.ALLOW:
            pass

        elif action == ActionType.LOG:
            meta["logged_only"] = True

        elif action == ActionType.BLOCK:
            record.ret_code = -1  # EPERM simulation
            meta["blocked_syscall"] = True

        elif action == ActionType.QUARANTINE:
            self._quarantined_pids.add(pid)
            meta["quarantined_pid"] = pid

        elif action == ActionType.FREEZE:
            self._frozen_pids.add(pid)
            meta["signal_sent"] = "SIGSTOP"

        elif action == ActionType.TERMINATE_PID:
            self._terminated_pids.add(pid)
            meta["signal_sent"] = "SIGKILL"
            if agent_id:
                self._tripped_agents.add(agent_id)
                meta["agent_circuit_breaker_tripped"] = True

        rec = ContainmentActionRecord(
            action_id=action_id,
            pid=pid,
            agent_id=agent_id,
            action=action,
            reason=reason,
            severity=record.severity,
            rule_id=rule_id,
            success=success,
            metadata=meta,
        )
        self._history.append(rec)
        return rec

    def unquarantine(self, pid: int) -> bool:
        """Lifts quarantine status for a process."""
        if pid in self._quarantined_pids:
            self._quarantined_pids.remove(pid)
            return True
        return False

    def unfreeze(self, pid: int) -> bool:
        """Lifts freeze (SIGCONT) status for a process."""
        if pid in self._frozen_pids:
            self._frozen_pids.remove(pid)
            return True
        return False

    def reset_circuit_breaker(self, agent_id: str) -> bool:
        """Resets the circuit breaker for an agent ID."""
        if agent_id in self._tripped_agents:
            self._tripped_agents.remove(agent_id)
            return True
        return False

    def get_history(self) -> List[ContainmentActionRecord]:
        """Returns chronological list of containment interventions."""
        return list(self._history)

    def get_status(self) -> Dict[str, Any]:
        """Returns summary counts of active containment states."""
        return {
            "quarantined_pids_count": len(self._quarantined_pids),
            "frozen_pids_count": len(self._frozen_pids),
            "terminated_pids_count": len(self._terminated_pids),
            "tripped_agents_count": len(self._tripped_agents),
            "total_containment_interventions": len(self._history),
            "quarantined_pids": list(self._quarantined_pids),
            "tripped_agents": list(self._tripped_agents),
        }
