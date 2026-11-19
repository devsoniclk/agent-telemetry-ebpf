"""
Data types and schemas for agent-telemetry-ebpf.
"""

from __future__ import annotations

import enum
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


class SyscallType(str, enum.Enum):
    """Supported syscall types intercepted by eBPF probes."""
    EXECVE = "execve"
    OPENAT = "openat"
    CONNECT = "connect"
    BIND = "bind"
    SOCKET = "socket"
    UNLINKAT = "unlinkat"
    CLONE = "clone"
    READ = "read"
    WRITE = "write"
    MPROTECT = "mprotect"
    KILL = "kill"


class ProbeType(str, enum.Enum):
    """eBPF probe attachment point mechanism."""
    KPROBE = "kprobe"
    KRETPROBE = "kretprobe"
    TRACEPOINT = "tracepoint"
    UPROBE = "uprobe"


class EventSeverity(str, enum.Enum):
    """Severity classification for intercepted syscall telemetry events."""
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ActionType(str, enum.Enum):
    """Containment or enforcement actions taken on policy evaluation."""
    ALLOW = "ALLOW"
    LOG = "LOG"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"
    FREEZE = "FREEZE"
    TERMINATE_PID = "TERMINATE_PID"


@dataclass
class ProcessContext:
    """Execution context of the calling process."""
    pid: int
    ppid: int = 1
    uid: int = 1000
    gid: int = 1000
    comm: str = "agent-worker"
    agent_id: Optional[str] = None
    session_id: Optional[str] = None
    cgroup_id: int = 0
    namespace_id: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ProcessContext:
        return cls(
            pid=int(data["pid"]),
            ppid=int(data.get("ppid", 1)),
            uid=int(data.get("uid", 1000)),
            gid=int(data.get("gid", 1000)),
            comm=str(data.get("comm", "agent-worker")),
            agent_id=data.get("agent_id"),
            session_id=data.get("session_id"),
            cgroup_id=int(data.get("cgroup_id", 0)),
            namespace_id=int(data.get("namespace_id", 0)),
        )


@dataclass
class TelemetryRecord:
    """Zero-overhead telemetry event record from kernel/emulated eBPF probe."""
    event_id: str
    seq_num: int
    timestamp_ns: int
    syscall: SyscallType
    probe_type: ProbeType
    process: ProcessContext
    args: Dict[str, Any]
    ret_code: int = 0
    latency_ns: int = 0
    severity: EventSeverity = EventSeverity.INFO
    action_taken: ActionType = ActionType.ALLOW
    rule_matched: Optional[str] = None
    taint_flags: int = 0
    payload_digest: str = ""

    def __post_init__(self) -> None:
        if not self.payload_digest:
            self.payload_digest = self.compute_digest()

    def compute_digest(self) -> str:
        content = (
            f"{self.seq_num}:{self.timestamp_ns}:{self.syscall.value}:"
            f"{self.process.pid}:{self.ret_code}:{json.dumps(self.args, sort_keys=True)}"
        )
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "seq_num": self.seq_num,
            "timestamp_ns": self.timestamp_ns,
            "syscall": self.syscall.value,
            "probe_type": self.probe_type.value,
            "process": self.process.to_dict(),
            "args": self.args,
            "ret_code": self.ret_code,
            "latency_ns": self.latency_ns,
            "severity": self.severity.value,
            "action_taken": self.action_taken.value,
            "rule_matched": self.rule_matched,
            "taint_flags": self.taint_flags,
            "payload_digest": self.payload_digest,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> TelemetryRecord:
        return cls(
            event_id=data["event_id"],
            seq_num=int(data["seq_num"]),
            timestamp_ns=int(data["timestamp_ns"]),
            syscall=SyscallType(data["syscall"]),
            probe_type=ProbeType(data["probe_type"]),
            process=ProcessContext.from_dict(data["process"]),
            args=data.get("args", {}),
            ret_code=int(data.get("ret_code", 0)),
            latency_ns=int(data.get("latency_ns", 0)),
            severity=EventSeverity(data.get("severity", "INFO")),
            action_taken=ActionType(data.get("action_taken", "ALLOW")),
            rule_matched=data.get("rule_matched"),
            taint_flags=int(data.get("taint_flags", 0)),
            payload_digest=data.get("payload_digest", ""),
        )


@dataclass
class PolicyRule:
    """Declarative security rule for anomaly containment."""
    rule_id: str
    name: str
    description: str
    syscall: Optional[SyscallType] = None
    path_patterns: List[str] = field(default_factory=list)
    ip_allowlist: List[str] = field(default_factory=list)
    ip_blocklist: List[str] = field(default_factory=list)
    port_allowlist: List[int] = field(default_factory=list)
    port_blocklist: List[int] = field(default_factory=list)
    binary_allowlist: List[str] = field(default_factory=list)
    binary_blocklist: List[str] = field(default_factory=list)
    severity: EventSeverity = EventSeverity.HIGH
    action: ActionType = ActionType.BLOCK
    taint_threshold: int = 1
    priority: int = 100

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "syscall": self.syscall.value if self.syscall else None,
            "path_patterns": self.path_patterns,
            "ip_allowlist": self.ip_allowlist,
            "ip_blocklist": self.ip_blocklist,
            "port_allowlist": self.port_allowlist,
            "port_blocklist": self.port_blocklist,
            "binary_allowlist": self.binary_allowlist,
            "binary_blocklist": self.binary_blocklist,
            "severity": self.severity.value,
            "action": self.action.value,
            "taint_threshold": self.taint_threshold,
            "priority": self.priority,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> PolicyRule:
        syscall_val = data.get("syscall")
        return cls(
            rule_id=data["rule_id"],
            name=data["name"],
            description=data.get("description", ""),
            syscall=SyscallType(syscall_val) if syscall_val else None,
            path_patterns=data.get("path_patterns", []),
            ip_allowlist=data.get("ip_allowlist", []),
            ip_blocklist=data.get("ip_blocklist", []),
            port_allowlist=data.get("port_allowlist", []),
            port_blocklist=data.get("port_blocklist", []),
            binary_allowlist=data.get("binary_allowlist", []),
            binary_blocklist=data.get("binary_blocklist", []),
            severity=EventSeverity(data.get("severity", "HIGH")),
            action=ActionType(data.get("action", "BLOCK")),
            taint_threshold=int(data.get("taint_threshold", 1)),
            priority=int(data.get("priority", 100)),
        )


@dataclass
class PolicyEvaluationResult:
    """Outcome of evaluating a telemetry record against active policies."""
    matched: bool
    rule: Optional[PolicyRule]
    action: ActionType
    reason: str
    severity: EventSeverity
    score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "matched": self.matched,
            "rule_id": self.rule.rule_id if self.rule else None,
            "action": self.action.value,
            "reason": self.reason,
            "severity": self.severity.value,
            "score": self.score,
        }
