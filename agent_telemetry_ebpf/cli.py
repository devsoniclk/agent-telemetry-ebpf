"""
Command-line interface for agent-telemetry-ebpf.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from agent_telemetry_ebpf.engine import TelemetryEngine
from agent_telemetry_ebpf.mcp_server import MCPServer
from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    ProcessContext,
    SyscallType,
)


def cmd_status(args: argparse.Namespace, engine: TelemetryEngine) -> int:
    report = engine.generate_audit_report()
    print("=== agent-telemetry-ebpf: Runtime Status ===")
    print(f"Active eBPF Probes:       {report['probes_active']}")
    print(f"Active Security Rules:    {report['rules_active']}")
    print(f"Total Events Processed:   {report['ringbuffer']['total_written']}")
    print(f"Events Dropped:           {report['ringbuffer']['dropped_count']}")
    print(f"Buffer Utilization:       {report['ringbuffer']['utilization_pct']}%")
    print(f"Containment Actions:      {report['containment']['total_containment_interventions']}")
    print(f"Audit Chain Length:       {report['audit_ledger']['total_entries']}")
    print(f"Merkle State Root:        {report['audit_ledger']['merkle_root']}")
    print(f"Chain Integrity Verified: {report['audit_ledger']['chain_valid']}")
    return 0


def cmd_trace(args: argparse.Namespace, engine: TelemetryEngine) -> int:
    # Seed a few simulated events if buffer is empty
    if engine.ringbuffer.is_empty():
        proc = ProcessContext(pid=1024, comm="python3", agent_id="agent-worker-01")
        engine.record_syscall(SyscallType.OPENAT, proc, {"pathname": "/etc/hosts", "flags": 0})
        engine.record_syscall(SyscallType.CONNECT, proc, {"ip": "1.1.1.1", "port": 443})

    events = engine.query_events(limit=args.limit)
    print(f"Showing last {len(events)} telemetry events:")
    for ev in reversed(events):
        print(
            f"[{ev.seq_num:06d}] {ev.syscall.value.upper():<8} "
            f"PID={ev.process.pid} comm={ev.process.comm} "
            f"action={ev.action_taken.value:<10} severity={ev.severity.value:<8} "
            f"rule={ev.rule_matched or 'NONE'}"
        )
    return 0


def cmd_policy(args: argparse.Namespace, engine: TelemetryEngine) -> int:
    rules = engine.policy.list_rules()
    print(f"Active Security Policies ({len(rules)} total):")
    for r in rules:
        print(f"  • [{r.rule_id}] {r.name} (action={r.action.value}, severity={r.severity.value}, prio={r.priority})")
        print(f"    {r.description}")
    return 0


def cmd_contain(args: argparse.Namespace, engine: TelemetryEngine) -> int:
    action = ActionType(args.action.upper())
    rec = engine.enforce_containment(args.pid, action, args.reason, args.agent_id)
    print(f"Containment executed: ID={rec.action_id} PID={rec.pid} Action={rec.action.value}")
    print(f"Reason: {rec.reason}")
    return 0


def cmd_benchmark(args: argparse.Namespace, engine: TelemetryEngine) -> int:
    count = args.count
    proc = ProcessContext(pid=4096, comm="bench-agent", agent_id="bench-01")
    args_dict = {"pathname": "/app/data/sample.txt", "flags": 0}

    print(f"Running zero-copy ringbuffer benchmark with {count:,} iterations...")
    t0 = time.perf_counter_ns()
    for _ in range(count):
        engine.record_syscall(SyscallType.OPENAT, proc, args_dict)
    t1 = time.perf_counter_ns()

    elapsed_s = (t1 - t0) / 1e9
    throughput = count / elapsed_s if elapsed_s > 0 else 0
    latency_us = (elapsed_s / count) * 1e6 if count > 0 else 0

    print(f"Completed in {elapsed_s:.4f}s")
    print(f"Throughput: {throughput:,.0f} ops/sec")
    print(f"Avg Latency: {latency_us:.3f} µs/op")
    return 0


def cmd_mcp(args: argparse.Namespace, engine: TelemetryEngine) -> int:
    server = MCPServer(engine)
    server.run_stdio()
    return 0


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-telemetry-ebpf",
        description="Low-Overhead Kernel-Level eBPF Telemetry Engine & Anomaly Containment",
    )
    subparsers = parser.add_subparsers(dest="command", help="Sub-command to execute")

    # status
    p_status = subparsers.add_parser("status", help="Inspect runtime health & metrics")

    # trace
    p_trace = subparsers.add_parser("trace", help="View recent telemetry trace events")
    p_trace.add_argument("--limit", type=int, default=25, help="Max records to display")

    # policy
    p_policy = subparsers.add_parser("policy", help="Inspect active containment policies")

    # contain
    p_contain = subparsers.add_parser("contain", help="Manually enforce containment on a PID")
    p_contain.add_argument("--pid", type=int, required=True, help="Target process PID")
    p_contain.add_argument("--action", choices=["QUARANTINE", "FREEZE", "TERMINATE_PID", "BLOCK"], default="QUARANTINE")
    p_contain.add_argument("--reason", default="Manual administrator intervention")
    p_contain.add_argument("--agent-id", default=None, help="Agent ID")

    # benchmark
    p_bench = subparsers.add_parser("benchmark", help="Run ringbuffer throughput benchmark")
    p_bench.add_argument("--count", type=int, default=10000, help="Number of records to push")

    # mcp
    p_mcp = subparsers.add_parser("mcp", help="Start FastMCP stdio server")

    parsed = parser.parse_args(argv)
    if not parsed.command:
        parser.print_help()
        return 0

    engine = TelemetryEngine()
    if parsed.command == "status":
        return cmd_status(parsed, engine)
    elif parsed.command == "trace":
        return cmd_trace(parsed, engine)
    elif parsed.command == "policy":
        return cmd_policy(parsed, engine)
    elif parsed.command == "contain":
        return cmd_contain(parsed, engine)
    elif parsed.command == "benchmark":
        return cmd_benchmark(parsed, engine)
    elif parsed.command == "mcp":
        return cmd_mcp(parsed, engine)

    return 0


if __name__ == "__main__":
    sys.exit(main())
