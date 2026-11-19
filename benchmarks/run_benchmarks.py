"""
High-throughput benchmark for zero-copy ringbuffer and eBPF probe telemetry.
"""

import time
from agent_telemetry_ebpf import TelemetryEngine, SyscallType, ProcessContext

def run():
    engine = TelemetryEngine(ringbuffer_capacity=16384, overwrite_on_overflow=True)
    proc = ProcessContext(pid=5000, comm="bench", agent_id="bench-agent")
    args = {"pathname": "/usr/lib/libssl.so", "flags": 0}

    iterations = 50000
    print(f"Running benchmark with {iterations:,} syscall interceptions...")

    t0 = time.perf_counter_ns()
    for _ in range(iterations):
        engine.record_syscall(SyscallType.OPENAT, proc, args)
    t1 = time.perf_counter_ns()

    total_time_s = (t1 - t0) / 1e9
    throughput = iterations / total_time_s
    latency_us = (total_time_s / iterations) * 1e6

    print(f"Elapsed: {total_time_s:.3f} s")
    print(f"Throughput: {throughput:,.0f} ops/sec")
    print(f"Average Latency: {latency_us:.3f} µs/op")
    print(f"Audit Entries: {engine.audit.entry_count:,}")
    print(f"Merkle Root: {engine.audit.compute_merkle_root()}")

if __name__ == "__main__":
    run()
