"""Unit tests for agent_telemetry_ebpf.probes."""

from agent_telemetry_ebpf.probes import SyscallProbeEmulator
from agent_telemetry_ebpf.types import ProbeType, ProcessContext, SyscallType

def test_probe_registration_lifecycle():
    emulator = SyscallProbeEmulator()
    assert len(emulator.list_probes()) == 0

    p1 = emulator.register_probe(SyscallType.EXECVE, ProbeType.TRACEPOINT)
    assert p1.syscall == SyscallType.EXECVE
    assert len(emulator.list_probes()) == 1

    p2 = emulator.register_probe(SyscallType.CONNECT, ProbeType.KPROBE, target_pid=999)
    assert p2.target_pid == 999
    assert len(emulator.list_probes()) == 2

    # Unregister
    assert emulator.unregister_probe(p1.probe_id) is True
    assert len(emulator.list_probes()) == 1
    assert emulator.unregister_probe("non_existent") is False

def test_probe_pid_filtering():
    emulator = SyscallProbeEmulator()
    emulator.register_probe(SyscallType.OPENAT, ProbeType.TRACEPOINT, target_pid=42)

    captured = []
    emulator.add_listener(lambda rec: captured.append(rec))

    # Intercept PID 42 (matching)
    rec1 = emulator.intercept_openat(pid=42, dirfd=-100, pathname="/etc/hosts", flags=0)
    assert rec1 is not None
    assert len(captured) == 1

    # Intercept PID 99 (not matching target_pid=42)
    rec2 = emulator.intercept_openat(pid=99, dirfd=-100, pathname="/etc/hosts", flags=0)
    assert rec2 is None
    assert len(captured) == 1

def test_specialized_syscall_interceptors():
    emulator = SyscallProbeEmulator()

    # Execve
    rec_exec = emulator.intercept_execve(pid=10, filename="/bin/cat", argv=["cat", "/file"])
    assert rec_exec.syscall == SyscallType.EXECVE
    assert rec_exec.args["filename"] == "/bin/cat"

    # Connect
    rec_conn = emulator.intercept_connect(pid=10, fd=3, ip="1.1.1.1", port=53)
    assert rec_conn.syscall == SyscallType.CONNECT
    assert rec_conn.args["ip"] == "1.1.1.1"
    assert rec_conn.args["port"] == 53

    # Bind
    rec_bind = emulator.intercept_bind(pid=10, fd=4, ip="0.0.0.0", port=8080)
    assert rec_bind.syscall == SyscallType.BIND
    assert rec_bind.args["port"] == 8080

    # Unlinkat
    rec_unlink = emulator.intercept_unlinkat(pid=10, dirfd=-100, pathname="/tmp/old.log")
    assert rec_unlink.syscall == SyscallType.UNLINKAT
    assert rec_unlink.args["pathname"] == "/tmp/old.log"

    # Mprotect
    rec_mprot = emulator.intercept_mprotect(pid=10, addr=0x7fff0000, length=4096, prot=7)
    assert rec_mprot.syscall == SyscallType.MPROTECT
    assert rec_mprot.args["prot"] == 7
