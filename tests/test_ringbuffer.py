"""Unit tests for agent_telemetry_ebpf.ringbuffer."""

import pytest
import threading
from agent_telemetry_ebpf.ringbuffer import RingBuffer, RingBufferConfig
from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    ProbeType,
    ProcessContext,
    SyscallType,
    TelemetryRecord,
)

def make_test_record(seq: int = 1, pid: int = 100) -> TelemetryRecord:
    proc = ProcessContext(pid=pid, comm="test-worker")
    return TelemetryRecord(
        event_id=f"ev-{seq}",
        seq_num=seq,
        timestamp_ns=1000 + seq,
        syscall=SyscallType.OPENAT,
        probe_type=ProbeType.TRACEPOINT,
        process=proc,
        args={"pathname": f"/tmp/file_{seq}.txt", "flags": 0},
    )

def test_binary_encode_decode():
    record = make_test_record(seq=123, pid=5432)
    record.ret_code = 0
    record.latency_ns = 350
    record.severity = EventSeverity.HIGH
    record.action_taken = ActionType.BLOCK
    record.rule_matched = "RULE-FS-001"

    encoded = RingBuffer.encode_record(record)
    assert len(encoded) > 36

    decoded = RingBuffer.decode_record(encoded)
    assert decoded.seq_num == 123
    assert decoded.process.pid == 5432
    assert decoded.syscall == SyscallType.OPENAT
    assert decoded.latency_ns == 350
    assert decoded.severity == EventSeverity.HIGH
    assert decoded.action_taken == ActionType.BLOCK
    assert decoded.rule_matched == "RULE-FS-001"
    assert decoded.args["pathname"] == "/tmp/file_123.txt"

def test_ringbuffer_push_pop_drain():
    rb = RingBuffer(RingBufferConfig(capacity=10))
    assert rb.is_empty()
    assert not rb.is_full()

    for i in range(5):
        rb.push(make_test_record(seq=i))

    assert rb.current_size == 5
    assert rb.total_written == 5

    # Pop one
    rec = rb.pop()
    assert rec is not None
    assert rec.args["pathname"] == "/tmp/file_0.txt"
    assert rb.current_size == 4

    # Drain rest
    drained = rb.drain()
    assert len(drained) == 4
    assert rb.is_empty()

def test_ringbuffer_drop_on_overflow():
    rb = RingBuffer(RingBufferConfig(capacity=3, overwrite_on_overflow=False))
    assert rb.push(make_test_record(seq=1))
    assert rb.push(make_test_record(seq=2))
    assert rb.push(make_test_record(seq=3))
    assert rb.is_full()

    # 4th push should be dropped
    assert not rb.push(make_test_record(seq=4))
    assert rb.dropped_count == 1
    assert rb.current_size == 3

def test_ringbuffer_overwrite_on_overflow():
    rb = RingBuffer(RingBufferConfig(capacity=3, overwrite_on_overflow=True))
    for i in range(5):
        rb.push(make_test_record(seq=i))

    assert rb.current_size == 3
    assert rb.dropped_count == 0
    snap = rb.snapshot()
    assert len(snap) == 3
    # Oldest 0 and 1 were evicted, leaving 2, 3, 4
    assert snap[0].args["pathname"] == "/tmp/file_2.txt"
    assert snap[2].args["pathname"] == "/tmp/file_4.txt"

def test_ringbuffer_concurrent_writes():
    rb = RingBuffer(RingBufferConfig(capacity=1000, overwrite_on_overflow=True))

    def writer(tid: int):
        for i in range(50):
            rb.push(make_test_record(seq=i, pid=tid * 100 + i))

    threads = [threading.Thread(target=writer, args=(t,)) for t in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert rb.total_written == 250
    assert rb.current_size == 250

def test_ringbuffer_invalid_decoding():
    with pytest.raises(ValueError, match="smaller than header size"):
        RingBuffer.decode_record(b"too_short")

    bad_magic = b"\x00\x00" + b"\x00" * 34
    with pytest.raises(ValueError, match="Invalid magic constant"):
        RingBuffer.decode_record(bad_magic)
