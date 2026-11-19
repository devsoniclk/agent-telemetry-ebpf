"""
Example demonstrating automated PID termination on unauthorized network egress.
"""

from agent_telemetry_ebpf import TelemetryEngine, SyscallType, ProcessContext

def main():
    engine = TelemetryEngine()
    worker = ProcessContext(pid=9999, comm="rogue-tool", agent_id="untrusted-worker")

    print("Emulating egress violation...")
    rec = engine.record_syscall(
        SyscallType.CONNECT,
        worker,
        {"fd": 5, "ip": "169.254.169.254", "port": 80}
    )
    print(f"Event: {rec.syscall.value} to {rec.args['ip']}:{rec.args['port']}")
    print(f"Action Enforced: {rec.action_taken.value}")
    print(f"Is PID Terminated: {engine.containment.is_pid_terminated(9999)}")
    print(f"Is Agent Tripped: {engine.containment.is_agent_tripped('untrusted-worker')}")

if __name__ == "__main__":
    main()
