"""
Declarative policy engine and real-time syscall anomaly evaluator.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    PolicyEvaluationResult,
    PolicyRule,
    SyscallType,
    TelemetryRecord,
)


class DefaultPolicies:
    """Pre-configured enterprise sandbox containment policies."""

    @staticmethod
    def get_all() -> List[PolicyRule]:
        return [
            # 1. Cloud metadata service exfiltration prevention
            PolicyRule(
                rule_id="RULE-NET-001",
                name="Block Cloud Metadata Egress",
                description="Blocks connections to link-local cloud metadata services (169.254.169.254)",
                syscall=SyscallType.CONNECT,
                ip_blocklist=["169.254.169.254", "fd00:ec2::254"],
                severity=EventSeverity.CRITICAL,
                action=ActionType.TERMINATE_PID,
                priority=10,
            ),
            # 2. Sensitive credential & configuration file protection
            PolicyRule(
                rule_id="RULE-FS-001",
                name="Protect Sensitive Credentials",
                description="Blocks access or modification of private keys, AWS/cloud tokens, and environment secrets",
                syscall=SyscallType.OPENAT,
                path_patterns=[
                    "*/.ssh/*",
                    "*/.aws/*",
                    "*/.env",
                    "*/.env.*",
                    "*/id_rsa",
                    "*/id_ed25519",
                    "/etc/shadow",
                    "/etc/passwd",
                    "*/.git/config",
                    "*/.config/gcloud/*",
                ],
                severity=EventSeverity.CRITICAL,
                action=ActionType.BLOCK,
                priority=20,
            ),
            # 3. Path traversal attack detection
            PolicyRule(
                rule_id="RULE-FS-002",
                name="Detect Path Traversal",
                description="Blocks openat/unlinkat containing explicit directory traversal '../..'",
                path_patterns=["*../..*", "*..%2f..*"],
                severity=EventSeverity.HIGH,
                action=ActionType.QUARANTINE,
                priority=25,
            ),
            # 4. Binary execution in transient or untrusted directories
            PolicyRule(
                rule_id="RULE-EXEC-001",
                name="Block Untrusted Binary Execution",
                description="Blocks execution of binaries or scripts residing in /tmp, /var/tmp, or /dev/shm",
                syscall=SyscallType.EXECVE,
                path_patterns=["/tmp/*", "/var/tmp/*", "/dev/shm/*"],
                severity=EventSeverity.CRITICAL,
                action=ActionType.TERMINATE_PID,
                priority=15,
            ),
            # 5. Reverse shell utility detection
            PolicyRule(
                rule_id="RULE-EXEC-002",
                name="Block Reverse Shell Utilities",
                description="Blocks invocation of network relay binaries commonly abused for reverse shells",
                syscall=SyscallType.EXECVE,
                binary_blocklist=["nc", "ncat", "netcat", "socat", "ngrok"],
                severity=EventSeverity.HIGH,
                action=ActionType.TERMINATE_PID,
                priority=30,
            ),
            # 6. W^X Memory Violation Guard (Executable & Writable Memory)
            PolicyRule(
                rule_id="RULE-MEM-001",
                name="Block W^X Memory Protection",
                description="Blocks mprotect calls combining PROT_WRITE (0x2) and PROT_EXEC (0x4)",
                syscall=SyscallType.MPROTECT,
                severity=EventSeverity.HIGH,
                action=ActionType.BLOCK,
                priority=40,
            ),
            # 7. Sensitive system file deletion freeze
            PolicyRule(
                rule_id="RULE-FS-003",
                name="Protect Immutable System Trees",
                description="Blocks file deletion in system libraries or host roots",
                syscall=SyscallType.UNLINKAT,
                path_patterns=["/etc/*", "/lib/*", "/usr/*", "/bin/*", "/sbin/*", "/var/log/*"],
                severity=EventSeverity.HIGH,
                action=ActionType.FREEZE,
                priority=35,
            ),
        ]


class SyscallPolicyEngine:
    """
    Evaluates telemetry records against declarative security rules,
    detecting egress violations, unauthorized file access, and memory anomalies.
    """

    def __init__(self, rules: Optional[List[PolicyRule]] = None) -> None:
        self._rules: List[PolicyRule] = []
        if rules is not None:
            for r in rules:
                self.add_rule(r)
        else:
            for r in DefaultPolicies.get_all():
                self.add_rule(r)

    def add_rule(self, rule: PolicyRule) -> None:
        """Adds a policy rule and maintains priority ordering (lower number = higher priority)."""
        self._rules.append(rule)
        self._rules.sort(key=lambda r: r.priority)

    def remove_rule(self, rule_id: str) -> bool:
        """Removes a rule by its unique ID."""
        initial_len = len(self._rules)
        self._rules = [r for r in self._rules if r.rule_id != rule_id]
        return len(self._rules) < initial_len

    def list_rules(self) -> List[PolicyRule]:
        """Returns all configured rules."""
        return list(self._rules)

    def evaluate(self, record: TelemetryRecord) -> PolicyEvaluationResult:
        """
        Evaluates a TelemetryRecord against configured rules in priority order.
        Returns the first matching policy violation or ALLOW if all rules pass.
        """
        for rule in self._rules:
            # Syscall filter match
            if rule.syscall is not None and rule.syscall != record.syscall:
                continue

            # Path pattern matching
            matched_path = self._match_path(rule, record)
            if matched_path:
                return PolicyEvaluationResult(
                    matched=True,
                    rule=rule,
                    action=rule.action,
                    reason=f"Path '{matched_path}' matched prohibited pattern in rule {rule.rule_id}: {rule.name}",
                    severity=rule.severity,
                    score=0.9,
                )

            # Network egress IP blocklist/allowlist matching
            matched_net = self._match_network(rule, record)
            if matched_net:
                return PolicyEvaluationResult(
                    matched=True,
                    rule=rule,
                    action=rule.action,
                    reason=matched_net,
                    severity=rule.severity,
                    score=1.0,
                )

            # Binary execution allowlist/blocklist matching
            matched_bin = self._match_binary(rule, record)
            if matched_bin:
                return PolicyEvaluationResult(
                    matched=True,
                    rule=rule,
                    action=rule.action,
                    reason=matched_bin,
                    severity=rule.severity,
                    score=0.95,
                )

            # Memory protection W^X check
            if record.syscall == SyscallType.MPROTECT and rule.rule_id == "RULE-MEM-001":
                prot = record.args.get("prot", 0)
                # PROT_WRITE = 0x2, PROT_EXEC = 0x4 -> (prot & 0x6) == 0x6
                if (prot & 0x06) == 0x06:
                    return PolicyEvaluationResult(
                        matched=True,
                        rule=rule,
                        action=rule.action,
                        reason=f"PROT_WRITE | PROT_EXEC detected (prot={prot:#x}) violating W^X policy",
                        severity=rule.severity,
                        score=0.85,
                    )

        # Default permit
        return PolicyEvaluationResult(
            matched=False,
            rule=None,
            action=ActionType.ALLOW,
            reason="All security invariants passed",
            severity=EventSeverity.INFO,
            score=0.0,
        )

    def _match_path(self, rule: PolicyRule, record: TelemetryRecord) -> Optional[str]:
        if not rule.path_patterns:
            return None

        # Extract target path from args
        target_path = record.args.get("pathname") or record.args.get("filename") or ""
        if not target_path:
            return None

        normalized_path = os.path.normpath(target_path)
        for pattern in rule.path_patterns:
            if fnmatch.fnmatch(target_path, pattern) or fnmatch.fnmatch(normalized_path, pattern):
                return target_path
            # Check base name as well
            if fnmatch.fnmatch(os.path.basename(target_path), pattern):
                return target_path
        return None

    def _match_network(self, rule: PolicyRule, record: TelemetryRecord) -> Optional[str]:
        if record.syscall not in (SyscallType.CONNECT, SyscallType.BIND, SyscallType.SOCKET):
            return None

        dest_ip = record.args.get("ip")
        dest_port = record.args.get("port")

        if dest_ip:
            # Check blocklist
            for blocked in rule.ip_blocklist:
                if self._ip_matches(dest_ip, blocked):
                    return f"Connection to prohibited IP '{dest_ip}' blocked by {rule.rule_id}"

            # Check allowlist if configured
            if rule.ip_allowlist:
                allowed = any(self._ip_matches(dest_ip, a) for a in rule.ip_allowlist)
                if not allowed:
                    return f"Connection to non-allowlisted IP '{dest_ip}' blocked by {rule.rule_id}"

        if dest_port is not None:
            if rule.port_blocklist and dest_port in rule.port_blocklist:
                return f"Connection to prohibited port {dest_port} blocked by {rule.rule_id}"
            if rule.port_allowlist and dest_port not in rule.port_allowlist:
                return f"Connection to unapproved port {dest_port} blocked by {rule.rule_id}"

        return None

    def _match_binary(self, rule: PolicyRule, record: TelemetryRecord) -> Optional[str]:
        if record.syscall != SyscallType.EXECVE:
            return None

        filename = record.args.get("filename", "")
        argv = record.args.get("argv", [])
        binary_name = os.path.basename(filename)

        # Check blocklist
        for blocked in rule.binary_blocklist:
            if binary_name == blocked or (argv and os.path.basename(argv[0]) == blocked):
                return f"Execution of blocked binary '{blocked}' intercepted by {rule.rule_id}"

        # Check allowlist
        if rule.binary_allowlist:
            allowed = binary_name in rule.binary_allowlist or (argv and os.path.basename(argv[0]) in rule.binary_allowlist)
            if not allowed:
                return f"Execution of non-allowlisted binary '{binary_name}' blocked by {rule.rule_id}"

        return None

    @staticmethod
    def _ip_matches(ip_str: str, pattern: str) -> bool:
        if ip_str == pattern:
            return True
        try:
            ip = ipaddress.ip_address(ip_str)
            network = ipaddress.ip_network(pattern, strict=False)
            return ip in network
        except ValueError:
            return False
