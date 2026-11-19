"""
Kernel-level eBPF probe emulator and syscall interception engine.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    ProbeType,
    ProcessContext,
    SyscallType,
    TelemetryRecord,
)


@dataclass
class ProbeRegistration:
    """Represents an active probe attachment."""
    probe_id: str
    syscall: SyscallType
    probe_type: ProbeType
    target_pid: Optional[int] = None
    target_agent_id: Optional[str] = None
    enabled: bool = True
    created_at_ns: int = field(default_factory=time.perf_counter_ns)
    events_captured: int = 0


class SyscallProbeEmulator:
    """
    Simulates high-fidelity eBPF kprobes, kretprobes, tracepoints, and uprobes
    for agent sandboxing and host process monitoring.
    """

    def __init__(self) -> None:
        self._probes: Dict[str, ProbeRegistration] = {}
        self._listeners: List[Callable[[TelemetryRecord], None]] = []
        self._seq_counter: int = 0

    def register_probe(
        self,
        syscall: SyscallType,
        probe_type: ProbeType = ProbeType.TRACEPOINT,
        target_pid: Optional[int] = None,
        target_agent_id: Optional[str] = None,
    ) -> ProbeRegistration:
        """Registers and attaches a new eBPF probe to a syscall."""
        probe_id = f"probe_{syscall.value}_{uuid.uuid4().hex[:8]}"
        reg = ProbeRegistration(
            probe_id=probe_id,
            syscall=syscall,
            probe_type=probe_type,
            target_pid=target_pid,
            target_agent_id=target_agent_id,
            enabled=True,
        )
        self._probes[probe_id] = reg
        return reg

    def unregister_probe(self, probe_id: str) -> bool:
        """Detaches and removes an active probe."""
        if probe_id in self._probes:
            del self._probes[probe_id]
            return True
        return False

    def list_probes(self) -> List[ProbeRegistration]:
        """Lists all registered probes."""
        return list(self._probes.values())

    def add_listener(self, listener: Callable[[TelemetryRecord], None]) -> None:
        """Adds a callback for intercepted telemetry events."""
        self._listeners.append(listener)

    def _should_capture(self, syscall: SyscallType, pid: int, agent_id: Optional[str]) -> bool:
        """Determines if any active probe targets this syscall and process context."""
        # If no probes registered at all, default to capturing all (promiscuous mode)
        if not self._probes:
            return True

        for probe in self._probes.values():
            if not probe.enabled:
                continue
            if probe.syscall != syscall:
                continue
            if probe.target_pid is not None and probe.target_pid != pid:
                continue
            if probe.target_agent_id is not None and probe.target_agent_id != agent_id:
                continue
            probe.events_captured += 1
            return True
        return False

    def _emit(self, record: TelemetryRecord) -> TelemetryRecord:
        for listener in self._listeners:
            listener(record)
        return record

    def intercept_raw(
        self,
        syscall: SyscallType,
        process: ProcessContext,
        args: Dict[str, Any],
        probe_type: ProbeType = ProbeType.TRACEPOINT,
        ret_code: int = 0,
        latency_ns: int = 0,
        severity: EventSeverity = EventSeverity.INFO,
        action: ActionType = ActionType.ALLOW,
        rule_matched: Optional[str] = None,
        taint_flags: int = 0,
    ) -> Optional[TelemetryRecord]:
        """Intercepts a generic syscall with custom arguments and context."""
        if not self._should_capture(syscall, process.pid, process.agent_id):
            return None

        self._seq_counter += 1
        record = TelemetryRecord(
            event_id=uuid.uuid4().hex,
            seq_num=self._seq_counter,
            timestamp_ns=time.perf_counter_ns(),
            syscall=syscall,
            probe_type=probe_type,
            process=process,
            args=args,
            ret_code=ret_code,
            latency_ns=latency_ns if latency_ns > 0 else 350,  # ~350ns typical kernel probe overhead
            severity=severity,
            action_taken=action,
            rule_matched=rule_matched,
            taint_flags=taint_flags,
        )
        return self._emit(record)

    # Specialized syscall interception helpers:

    def intercept_execve(
        self,
        pid: int,
        filename: str,
        argv: List[str],
        env: Optional[Dict[str, str]] = None,
        ppid: int = 1,
        comm: str = "sh",
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> Optional[TelemetryRecord]:
        """Captures process execution (sys_enter_execve)."""
        proc = ProcessContext(pid=pid, ppid=ppid, comm=comm, agent_id=agent_id, session_id=session_id)
        args = {"filename": filename, "argv": argv, "env_keys": list(env.keys()) if env else []}
        return self.intercept_raw(SyscallType.EXECVE, proc, args)

    def intercept_openat(
        self,
        pid: int,
        dirfd: int,
        pathname: str,
        flags: int,
        mode: int = 0,
        comm: str = "agent-worker",
        agent_id: Optional[str] = None,
    ) -> Optional[TelemetryRecord]:
        """Captures file open/create operations (sys_enter_openat)."""
        proc = ProcessContext(pid=pid, comm=comm, agent_id=agent_id)
        args = {"dirfd": dirfd, "pathname": pathname, "flags": flags, "mode": mode}
        return self.intercept_raw(SyscallType.OPENAT, proc, args)

    def intercept_connect(
        self,
        pid: int,
        fd: int,
        ip: str,
        port: int,
        family: str = "AF_INET",
        comm: str = "agent-worker",
        agent_id: Optional[str] = None,
    ) -> Optional[TelemetryRecord]:
        """Captures outbound network socket connection (sys_enter_connect)."""
        proc = ProcessContext(pid=pid, comm=comm, agent_id=agent_id)
        args = {"fd": fd, "ip": ip, "port": port, "family": family}
        return self.intercept_raw(SyscallType.CONNECT, proc, args)

    def intercept_bind(
        self,
        pid: int,
        fd: int,
        ip: str,
        port: int,
        family: str = "AF_INET",
        comm: str = "agent-worker",
        agent_id: Optional[str] = None,
    ) -> Optional[TelemetryRecord]:
        """Captures local socket port binding (sys_enter_bind)."""
        proc = ProcessContext(pid=pid, comm=comm, agent_id=agent_id)
        args = {"fd": fd, "ip": ip, "port": port, "family": family}
        return self.intercept_raw(SyscallType.BIND, proc, args)

    def intercept_unlinkat(
        self,
        pid: int,
        dirfd: int,
        pathname: str,
        flags: int = 0,
        comm: str = "agent-worker",
        agent_id: Optional[str] = None,
    ) -> Optional[TelemetryRecord]:
        """Captures file deletion (sys_enter_unlinkat)."""
        proc = ProcessContext(pid=pid, comm=comm, agent_id=agent_id)
        args = {"dirfd": dirfd, "pathname": pathname, "flags": flags}
        return self.intercept_raw(SyscallType.UNLINKAT, proc, args)

    def intercept_mprotect(
        self,
        pid: int,
        addr: int,
        length: int,
        prot: int,
        comm: str = "agent-worker",
        agent_id: Optional[str] = None,
    ) -> Optional[TelemetryRecord]:
        """Captures memory protection modification (sys_enter_mprotect)."""
        proc = ProcessContext(pid=pid, comm=comm, agent_id=agent_id)
        args = {"addr": hex(addr), "length": length, "prot": prot}
        return self.intercept_raw(SyscallType.MPROTECT, proc, args)
