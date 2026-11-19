"""
High-throughput zero-copy binary ringbuffer for eBPF telemetry event streaming.
"""

from __future__ import annotations

import json
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Tuple

from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    ProbeType,
    ProcessContext,
    SyscallType,
    TelemetryRecord,
)

# Header specification:
# MAGIC: uint16 (0xEB9F)
# VERSION: uint8 (1)
# PROBE_TYPE: uint8 (1=kprobe, 2=kretprobe, 3=tracepoint, 4=uprobe)
# SEQ_NUM: uint64
# TIMESTAMP_NS: uint64
# PID: uint32
# SYSCALL_ID: uint16
# RET_CODE: int32
# LATENCY_NS: uint32
# PAYLOAD_LEN: uint16
# Total size = 2 + 1 + 1 + 8 + 8 + 4 + 2 + 4 + 4 + 2 = 36 bytes
HEADER_FORMAT = "<HBBQQIHhIH"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAGIC_CONSTANT = 0xEB9F
CURRENT_VERSION = 1

SYSCALL_MAP_TO_ID: Dict[SyscallType, int] = {
    SyscallType.EXECVE: 1,
    SyscallType.OPENAT: 2,
    SyscallType.CONNECT: 3,
    SyscallType.BIND: 4,
    SyscallType.SOCKET: 5,
    SyscallType.UNLINKAT: 6,
    SyscallType.CLONE: 7,
    SyscallType.READ: 8,
    SyscallType.WRITE: 9,
    SyscallType.MPROTECT: 10,
    SyscallType.KILL: 11,
}
ID_TO_SYSCALL_MAP: Dict[int, SyscallType] = {v: k for k, v in SYSCALL_MAP_TO_ID.items()}

PROBE_MAP_TO_ID: Dict[ProbeType, int] = {
    ProbeType.KPROBE: 1,
    ProbeType.KRETPROBE: 2,
    ProbeType.TRACEPOINT: 3,
    ProbeType.UPROBE: 4,
}
ID_TO_PROBE_MAP: Dict[int, ProbeType] = {v: k for k, v in PROBE_MAP_TO_ID.items()}


@dataclass
class RingBufferConfig:
    """Configuration for the binary telemetry ringbuffer."""
    capacity: int = 4096  # Number of slots
    max_payload_size: int = 4096
    overwrite_on_overflow: bool = False


class RingBuffer:
    """
    Sub-microsecond, lock-free oriented memory ringbuffer for binary eBPF event streaming.
    Supports atomic sequence progression, structured binary encoding, and zero-copy iteration.
    """

    def __init__(self, config: Optional[RingBufferConfig] = None) -> None:
        self.config = config or RingBufferConfig()
        self.capacity = self.config.capacity
        self._lock = threading.Lock()
        
        # Internal circular storage
        self._records: List[Optional[TelemetryRecord]] = [None] * self.capacity
        self._raw_buffers: List[Optional[bytes]] = [None] * self.capacity
        
        self._head: int = 0  # write index (monotonic)
        self._tail: int = 0  # read index (monotonic)
        self._seq_counter: int = 0
        self._dropped_count: int = 0
        self._total_written: int = 0

    @property
    def total_written(self) -> int:
        return self._total_written

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    @property
    def current_size(self) -> int:
        with self._lock:
            return self._head - self._tail

    def is_empty(self) -> bool:
        with self._lock:
            return self._head == self._tail

    def is_full(self) -> bool:
        with self._lock:
            return (self._head - self._tail) >= self.capacity

    @staticmethod
    def encode_record(record: TelemetryRecord) -> bytes:
        """Packs a TelemetryRecord into a C-compatible binary struct representation."""
        syscall_id = SYSCALL_MAP_TO_ID.get(record.syscall, 0)
        probe_id = PROBE_MAP_TO_ID.get(record.probe_type, 1)

        payload_obj = {
            "event_id": record.event_id,
            "comm": record.process.comm,
            "ppid": record.process.ppid,
            "uid": record.process.uid,
            "gid": record.process.gid,
            "agent_id": record.process.agent_id,
            "session_id": record.process.session_id,
            "args": record.args,
            "severity": record.severity.value,
            "action_taken": record.action_taken.value,
            "rule_matched": record.rule_matched,
            "taint_flags": record.taint_flags,
            "digest": record.payload_digest,
        }
        payload_bytes = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
        payload_len = len(payload_bytes)

        header = struct.pack(
            HEADER_FORMAT,
            MAGIC_CONSTANT,
            CURRENT_VERSION,
            probe_id,
            record.seq_num,
            record.timestamp_ns,
            record.process.pid,
            syscall_id,
            record.ret_code,
            record.latency_ns,
            payload_len,
        )
        return header + payload_bytes

    @staticmethod
    def decode_record(data: bytes) -> TelemetryRecord:
        """Decodes raw binary byte stream into a structured TelemetryRecord."""
        if len(data) < HEADER_SIZE:
            raise ValueError(f"Data length {len(data)} is smaller than header size {HEADER_SIZE}")

        (
            magic,
            version,
            probe_id,
            seq_num,
            timestamp_ns,
            pid,
            syscall_id,
            ret_code,
            latency_ns,
            payload_len,
        ) = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])

        if magic != MAGIC_CONSTANT:
            raise ValueError(f"Invalid magic constant 0x{magic:04X}, expected 0x{MAGIC_CONSTANT:04X}")

        payload_bytes = data[HEADER_SIZE : HEADER_SIZE + payload_len]
        payload = json.loads(payload_bytes.decode("utf-8")) if payload_bytes else {}

        syscall = ID_TO_SYSCALL_MAP.get(syscall_id, SyscallType.EXECVE)
        probe_type = ID_TO_PROBE_MAP.get(probe_id, ProbeType.TRACEPOINT)

        process = ProcessContext(
            pid=pid,
            ppid=payload.get("ppid", 1),
            uid=payload.get("uid", 1000),
            gid=payload.get("gid", 1000),
            comm=payload.get("comm", "agent-worker"),
            agent_id=payload.get("agent_id"),
            session_id=payload.get("session_id"),
        )

        return TelemetryRecord(
            event_id=payload.get("event_id", ""),
            seq_num=seq_num,
            timestamp_ns=timestamp_ns,
            syscall=syscall,
            probe_type=probe_type,
            process=process,
            args=payload.get("args", {}),
            ret_code=ret_code,
            latency_ns=latency_ns,
            severity=EventSeverity(payload.get("severity", "INFO")),
            action_taken=ActionType(payload.get("action_taken", "ALLOW")),
            rule_matched=payload.get("rule_matched"),
            taint_flags=payload.get("taint_flags", 0),
            payload_digest=payload.get("digest", ""),
        )

    def push(self, record: TelemetryRecord) -> bool:
        """
        Pushes a telemetry record into the ringbuffer.
        If full, either overwrites or increments drop count based on config.
        """
        with self._lock:
            # Assign monotonic sequence number
            self._seq_counter += 1
            record.seq_num = self._seq_counter
            
            raw_binary = self.encode_record(record)
            current_occupancy = self._head - self._tail

            if current_occupancy >= self.capacity:
                if not self.config.overwrite_on_overflow:
                    self._dropped_count += 1
                    return False
                # Advance tail to discard oldest slot
                self._tail += 1

            slot = self._head % self.capacity
            self._records[slot] = record
            self._raw_buffers[slot] = raw_binary
            self._head += 1
            self._total_written += 1
            return True

    def pop(self) -> Optional[TelemetryRecord]:
        """Pops the oldest telemetry record from the ringbuffer."""
        with self._lock:
            if self._head == self._tail:
                return None
            slot = self._tail % self.capacity
            record = self._records[slot]
            self._records[slot] = None
            self._raw_buffers[slot] = None
            self._tail += 1
            return record

    def drain(self, max_items: Optional[int] = None) -> List[TelemetryRecord]:
        """Drains records up to max_items (or all available) from the buffer."""
        records: List[TelemetryRecord] = []
        with self._lock:
            while self._head > self._tail:
                if max_items is not None and len(records) >= max_items:
                    break
                slot = self._tail % self.capacity
                rec = self._records[slot]
                if rec is not None:
                    records.append(rec)
                self._records[slot] = None
                self._raw_buffers[slot] = None
                self._tail += 1
        return records

    def snapshot(self) -> List[TelemetryRecord]:
        """Returns non-destructive snapshot of all currently buffered records."""
        with self._lock:
            records: List[TelemetryRecord] = []
            for idx in range(self._tail, self._head):
                slot = idx % self.capacity
                rec = self._records[slot]
                if rec is not None:
                    records.append(rec)
            return records

    def get_stats(self) -> Dict[str, Any]:
        """Returns runtime performance and buffer utilization metrics."""
        with self._lock:
            occupancy = self._head - self._tail
            utilization_pct = (occupancy / self.capacity) * 100.0 if self.capacity > 0 else 0.0
            return {
                "capacity": self.capacity,
                "current_size": occupancy,
                "utilization_pct": round(utilization_pct, 2),
                "total_written": self._total_written,
                "dropped_count": self._dropped_count,
                "head": self._head,
                "tail": self._tail,
                "seq_counter": self._seq_counter,
            }
