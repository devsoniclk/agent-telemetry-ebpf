"""
Master telemetry engine facade coordinating eBPF probes, zero-copy ringbuffer,
policy evaluation, anomaly containment, and cryptographic audit logging.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from agent_telemetry_ebpf.audit import ForensicAuditLedger
from agent_telemetry_ebpf.containment import ContainmentActionRecord, ContainmentEngine
from agent_telemetry_ebpf.policy import DefaultPolicies, SyscallPolicyEngine
from agent_telemetry_ebpf.probes import ProbeRegistration, SyscallProbeEmulator
from agent_telemetry_ebpf.ringbuffer import RingBuffer, RingBufferConfig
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


class TelemetryEngine:
    """
    Unified high-performance telemetry engine for autonomous agent runtimes.
    """

    def __init__(
        self,
        ringbuffer_capacity: int = 4096,
        rules: Optional[List[PolicyRule]] = None,
        overwrite_on_overflow: bool = False,
    ) -> None:
        self.probes = SyscallProbeEmulator()
        self.ringbuffer = RingBuffer(
            RingBufferConfig(
                capacity=ringbuffer_capacity,
                overwrite_on_overflow=overwrite_on_overflow,
            )
        )
        self.policy = SyscallPolicyEngine(rules=rules)
        self.containment = ContainmentEngine()
        self.audit = ForensicAuditLedger()

    def attach_probe(
        self,
        syscall: SyscallType,
        probe_type: ProbeType = ProbeType.TRACEPOINT,
        target_pid: Optional[int] = None,
        target_agent_id: Optional[str] = None,
    ) -> ProbeRegistration:
        """Attaches an eBPF probe to a specific syscall and target."""
        return self.probes.register_probe(syscall, probe_type, target_pid, target_agent_id)

    def detach_probe(self, probe_id: str) -> bool:
        """Detaches an existing eBPF probe."""
        return self.probes.unregister_probe(probe_id)

    def list_probes(self) -> List[ProbeRegistration]:
        """Lists all registered probes."""
        return self.probes.list_probes()

    def record_syscall(
        self,
        syscall: SyscallType,
        process: ProcessContext,
        args: Dict[str, Any],
        probe_type: ProbeType = ProbeType.TRACEPOINT,
        ret_code: int = 0,
        latency_ns: int = 0,
        taint_flags: int = 0,
    ) -> TelemetryRecord:
        """
        Intercepts and processes a syscall lifecycle:
        1. Checks active containment suppression.
        2. Evaluates declarative security policies.
        3. Executes containment interventions if violated.
        4. Streams event into zero-copy ringbuffer.
        5. Appends to cryptographic SHA-256 hash-chained audit ledger.
        """
        # Step 1: Check if already suppressed by containment
        if self.containment.should_suppress_execution(process.pid, process.agent_id):
            action_taken = ActionType.BLOCK
            severity = EventSeverity.HIGH
            rule_matched = "CONTAINMENT-ACTIVE-SUPPRESSION"
            ret_code = -1
        else:
            action_taken = ActionType.ALLOW
            severity = EventSeverity.INFO
            rule_matched = None

        # Build raw record
        record = self.probes.intercept_raw(
            syscall=syscall,
            process=process,
            args=args,
            probe_type=probe_type,
            ret_code=ret_code,
            latency_ns=latency_ns if latency_ns > 0 else 420,
            severity=severity,
            action=action_taken,
            rule_matched=rule_matched,
            taint_flags=taint_flags,
        )
        if record is None:
            # Probe filter did not capture; construct standard record
            record = TelemetryRecord(
                event_id=uuid.uuid4().hex,
                seq_num=0,
                timestamp_ns=time.perf_counter_ns(),
                syscall=syscall,
                probe_type=probe_type,
                process=process,
                args=args,
                ret_code=ret_code,
                latency_ns=latency_ns or 350,
                severity=severity,
                action_taken=action_taken,
                rule_matched=rule_matched,
                taint_flags=taint_flags,
            )

        # Step 2: Policy evaluation if not already suppressed
        if record.rule_matched != "CONTAINMENT-ACTIVE-SUPPRESSION":
            eval_result = self.policy.evaluate(record)
            if eval_result.matched:
                record.action_taken = eval_result.action
                record.severity = eval_result.severity
                record.rule_matched = eval_result.rule.rule_id if eval_result.rule else None

                # Step 3: Trigger containment intervention
                self.containment.execute_action(
                    record=record,
                    action=eval_result.action,
                    reason=eval_result.reason,
                    rule_id=record.rule_matched,
                )

        # Step 4: Stream into ringbuffer
        self.ringbuffer.push(record)

        # Step 5: Append to tamper-evident audit ledger
        self.audit.append(record)

        return record

    def query_events(
        self,
        pid: Optional[int] = None,
        agent_id: Optional[str] = None,
        syscall: Optional[SyscallType] = None,
        severity: Optional[EventSeverity] = None,
        action: Optional[ActionType] = None,
        min_seq: int = 0,
        limit: int = 100,
    ) -> List[TelemetryRecord]:
        """Queries telemetry events from the ringbuffer snapshot matching filter criteria."""
        snapshot = self.ringbuffer.snapshot()
        matches: List[TelemetryRecord] = []

        for rec in reversed(snapshot):
            if rec.seq_num < min_seq:
                continue
            if pid is not None and rec.process.pid != pid:
                continue
            if agent_id is not None and rec.process.agent_id != agent_id:
                continue
            if syscall is not None and rec.syscall != syscall:
                continue
            if severity is not None and rec.severity != severity:
                continue
            if action is not None and rec.action_taken != action:
                continue

            matches.append(rec)
            if len(matches) >= limit:
                break

        return matches

    def evaluate_policy(self, record: TelemetryRecord) -> PolicyEvaluationResult:
        """Evaluates policy on an individual record without executing containment."""
        return self.policy.evaluate(record)

    def enforce_containment(
        self,
        pid: int,
        action: ActionType,
        reason: str,
        agent_id: Optional[str] = None,
    ) -> ContainmentActionRecord:
        """Manually triggers containment on a target process."""
        proc = ProcessContext(pid=pid, agent_id=agent_id)
        dummy_rec = TelemetryRecord(
            event_id=uuid.uuid4().hex,
            seq_num=0,
            timestamp_ns=time.perf_counter_ns(),
            syscall=SyscallType.KILL,
            probe_type=ProbeType.TRACEPOINT,
            process=proc,
            args={"manual_intervention": True},
            severity=EventSeverity.CRITICAL,
        )
        return self.containment.execute_action(dummy_rec, action, reason, "MANUAL-OVERRIDE")

    def generate_audit_report(self) -> Dict[str, Any]:
        """Generates comprehensive cryptographic and operational audit report."""
        audit_dossier = self.audit.export_dossier()
        rb_stats = self.ringbuffer.get_stats()
        containment_stats = self.containment.get_status()

        return {
            "timestamp_ns": time.perf_counter_ns(),
            "ringbuffer": rb_stats,
            "containment": containment_stats,
            "audit_ledger": audit_dossier,
            "probes_active": len(self.probes.list_probes()),
            "rules_active": len(self.policy.list_rules()),
        }

    def get_metrics(self) -> Dict[str, Any]:
        """Returns concise operational health metrics."""
        return {
            "total_events_processed": self.ringbuffer.total_written,
            "dropped_events": self.ringbuffer.dropped_count,
            "buffer_utilization_pct": self.ringbuffer.get_stats()["utilization_pct"],
            "interventions_count": len(self.containment.get_history()),
            "audit_chain_length": self.audit.entry_count,
            "audit_merkle_root": self.audit.compute_merkle_root(),
        }
