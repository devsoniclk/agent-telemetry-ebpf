"""
agent-telemetry-ebpf: Low-overhead kernel-level eBPF telemetry engine,
zero-copy ringbuffer, and real-time syscall anomaly containment for AI agents.
"""

from agent_telemetry_ebpf.types import (
    SyscallType,
    ProbeType,
    EventSeverity,
    ActionType,
    ProcessContext,
    TelemetryRecord,
    PolicyRule,
    PolicyEvaluationResult,
)
from agent_telemetry_ebpf.ringbuffer import RingBuffer, RingBufferConfig
from agent_telemetry_ebpf.probes import SyscallProbeEmulator, ProbeRegistration
from agent_telemetry_ebpf.policy import SyscallPolicyEngine, DefaultPolicies
from agent_telemetry_ebpf.containment import ContainmentEngine, ContainmentActionRecord
from agent_telemetry_ebpf.audit import ForensicAuditLedger, MerkleProof
from agent_telemetry_ebpf.engine import TelemetryEngine

__version__ = "0.1.0"
__all__ = [
    "SyscallType",
    "ProbeType",
    "EventSeverity",
    "ActionType",
    "ProcessContext",
    "TelemetryRecord",
    "PolicyRule",
    "PolicyEvaluationResult",
    "RingBuffer",
    "RingBufferConfig",
    "SyscallProbeEmulator",
    "ProbeRegistration",
    "SyscallPolicyEngine",
    "DefaultPolicies",
    "ContainmentEngine",
    "ContainmentActionRecord",
    "ForensicAuditLedger",
    "MerkleProof",
    "TelemetryEngine",
]
