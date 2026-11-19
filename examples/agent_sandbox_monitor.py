"""
Example demonstrating eBPF syscall monitoring of an AI agent tool runner.
"""

from agent_telemetry_ebpf import TelemetryEngine, SyscallType, ProcessContext

def main():
    engine = TelemetryEngine()
    print("=== Agent Sandbox Telemetry Monitor ===")

    # Simulate an agent worker executing tools
    worker = ProcessContext(pid=1337, comm="agent-runner", agent_id="agent-atlas-01")

    # 1. Normal file read
    print("\n1. Intercepting benign file read...")
    rec1 = engine.record_syscall(
        SyscallType.OPENAT,
        worker,
        {"dirfd": -100, "pathname": "/app/src/main.py", "flags": 0}
    )
    print(f"Action: {rec1.action_taken.value} | Rule: {rec1.rule_matched} | Severity: {rec1.severity.value}")

    # 2. Malicious attempt to read private key
    print("\n2. Intercepting unauthorized credential access...")
    rec2 = engine.record_syscall(
        SyscallType.OPENAT,
        worker,
        {"dirfd": -100, "pathname": "/root/.ssh/id_rsa", "flags": 0}
    )
    print(f"Action: {rec2.action_taken.value} | Rule: {rec2.rule_matched} | Severity: {rec2.severity.value}")

    # 3. Attempting metadata service egress
    print("\n3. Intercepting cloud metadata exfiltration attempt...")
    rec3 = engine.record_syscall(
        SyscallType.CONNECT,
        worker,
        {"fd": 3, "ip": "169.254.169.254", "port": 80}
    )
    print(f"Action: {rec3.action_taken.value} | Rule: {rec3.rule_matched} | Severity: {rec3.severity.value}")

    # Verify cryptographic audit chain
    valid, err = engine.audit.verify_integrity()
    print(f"\nCryptographic Chain Valid: {valid} (Merkle Root: {engine.audit.compute_merkle_root()[:16]}...)")

if __name__ == "__main__":
    main()
