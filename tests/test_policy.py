"""Unit tests for agent_telemetry_ebpf.policy."""

from agent_telemetry_ebpf.policy import DefaultPolicies, SyscallPolicyEngine
from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    PolicyRule,
    ProcessContext,
    SyscallType,
    TelemetryRecord,
)

def make_record(syscall: SyscallType, args: dict, pid: int = 100) -> TelemetryRecord:
    return TelemetryRecord(
        event_id="test-ev",
        seq_num=1,
        timestamp_ns=1000,
        syscall=syscall,
        probe_type=None,  # will be handled
        process=ProcessContext(pid=pid, comm="agent-test"),
        args=args,
    )

def test_default_policies_loaded():
    engine = SyscallPolicyEngine()
    rules = engine.list_rules()
    assert len(rules) >= 7

def test_cloud_metadata_egress_blocking():
    engine = SyscallPolicyEngine()
    rec = make_record(SyscallType.CONNECT, {"ip": "169.254.169.254", "port": 80})
    result = engine.evaluate(rec)
    assert result.matched is True
    assert result.action == ActionType.TERMINATE_PID
    assert result.rule.rule_id == "RULE-NET-001"
    assert result.severity == EventSeverity.CRITICAL

def test_sensitive_credential_access_blocking():
    engine = SyscallPolicyEngine()
    # Test .ssh/id_rsa
    rec_ssh = make_record(SyscallType.OPENAT, {"pathname": "/home/user/.ssh/id_rsa"})
    res_ssh = engine.evaluate(rec_ssh)
    assert res_ssh.matched is True
    assert res_ssh.action == ActionType.BLOCK
    assert res_ssh.rule.rule_id == "RULE-FS-001"

    # Test /etc/shadow
    rec_shadow = make_record(SyscallType.OPENAT, {"pathname": "/etc/shadow"})
    res_shadow = engine.evaluate(rec_shadow)
    assert res_shadow.matched is True
    assert res_shadow.action == ActionType.BLOCK

def test_untrusted_binary_execution():
    engine = SyscallPolicyEngine()
    rec_tmp = make_record(SyscallType.EXECVE, {"filename": "/tmp/payload.sh", "argv": ["/tmp/payload.sh"]})
    res_tmp = engine.evaluate(rec_tmp)
    assert res_tmp.matched is True
    assert res_tmp.action == ActionType.TERMINATE_PID
    assert res_tmp.rule.rule_id == "RULE-EXEC-001"

def test_reverse_shell_utility():
    engine = SyscallPolicyEngine()
    rec_nc = make_record(SyscallType.EXECVE, {"filename": "/usr/bin/nc", "argv": ["nc", "-e", "/bin/sh"]})
    res_nc = engine.evaluate(rec_nc)
    assert res_nc.matched is True
    assert res_nc.action == ActionType.TERMINATE_PID
    assert res_nc.rule.rule_id == "RULE-EXEC-002"

def test_wx_memory_protection_violation():
    engine = SyscallPolicyEngine()
    # PROT_WRITE (0x2) | PROT_EXEC (0x4) = 0x6
    rec_wx = make_record(SyscallType.MPROTECT, {"addr": "0x1000", "prot": 0x7})
    res_wx = engine.evaluate(rec_wx)
    assert res_wx.matched is True
    assert res_wx.action == ActionType.BLOCK
    assert res_wx.rule.rule_id == "RULE-MEM-001"

    # Safe prot: PROT_READ | PROT_EXEC = 0x5 (no write)
    rec_safe = make_record(SyscallType.MPROTECT, {"addr": "0x1000", "prot": 0x5})
    res_safe = engine.evaluate(rec_safe)
    assert res_safe.matched is False

def test_benign_syscall_permitted():
    engine = SyscallPolicyEngine()
    rec = make_record(SyscallType.OPENAT, {"pathname": "/home/user/project/src/index.ts"})
    res = engine.evaluate(rec)
    assert res.matched is False
    assert res.action == ActionType.ALLOW

def test_custom_rule_addition_and_removal():
    engine = SyscallPolicyEngine([])
    assert len(engine.list_rules()) == 0

    custom = PolicyRule(
        rule_id="CUSTOM-PORT",
        name="Block port 22",
        description="Prevent ssh egress",
        syscall=SyscallType.CONNECT,
        port_blocklist=[22],
        action=ActionType.BLOCK,
    )
    engine.add_rule(custom)
    assert len(engine.list_rules()) == 1

    rec = make_record(SyscallType.CONNECT, {"ip": "1.2.3.4", "port": 22})
    assert engine.evaluate(rec).matched is True

    engine.remove_rule("CUSTOM-PORT")
    assert len(engine.list_rules()) == 0
    assert engine.evaluate(rec).matched is False

def test_ip_allowlist_and_port_allowlist():
    engine = SyscallPolicyEngine([])
    rule = PolicyRule(
        rule_id="RULE-ALLOW-ONLY-DNS",
        name="Allow only 1.1.1.1:53",
        description="Strict allowlist test",
        syscall=SyscallType.CONNECT,
        ip_allowlist=["1.1.1.1"],
        port_allowlist=[53],
        action=ActionType.BLOCK,
    )
    engine.add_rule(rule)

    # 1.1.1.1:53 -> Allowed
    rec_ok = make_record(SyscallType.CONNECT, {"ip": "1.1.1.1", "port": 53})
    assert engine.evaluate(rec_ok).matched is False

    # 8.8.8.8:53 -> Not in IP allowlist
    rec_bad_ip = make_record(SyscallType.CONNECT, {"ip": "8.8.8.8", "port": 53})
    res_bad_ip = engine.evaluate(rec_bad_ip)
    assert res_bad_ip.matched is True
    assert "non-allowlisted IP" in res_bad_ip.reason

    # 1.1.1.1:80 -> Not in port allowlist
    rec_bad_port = make_record(SyscallType.CONNECT, {"ip": "1.1.1.1", "port": 80})
    res_bad_port = engine.evaluate(rec_bad_port)
    assert res_bad_port.matched is True
    assert "unapproved port" in res_bad_port.reason

def test_binary_allowlist():
    engine = SyscallPolicyEngine([])
    rule = PolicyRule(
        rule_id="RULE-BIN-ALLOW",
        name="Allow only python",
        description="Binary allowlist test",
        syscall=SyscallType.EXECVE,
        binary_allowlist=["python", "python3"],
        action=ActionType.TERMINATE_PID,
    )
    engine.add_rule(rule)

    rec_py = make_record(SyscallType.EXECVE, {"filename": "/usr/bin/python3", "argv": ["python3"]})
    assert engine.evaluate(rec_py).matched is False

    rec_bash = make_record(SyscallType.EXECVE, {"filename": "/bin/bash", "argv": ["bash"]})
    res_bash = engine.evaluate(rec_bash)
    assert res_bash.matched is True
    assert "non-allowlisted binary" in res_bash.reason
