# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-19
### Added
- Low-overhead kernel eBPF probe emulator intercepting syscall lifecycles (`execve`, `openat`, `connect`, `bind`, `socket`, `unlinkat`, `clone`, `read`, `write`, `mprotect`).
- Zero-copy C-struct binary ringbuffer with sub-microsecond event collection, atomic sequence ordering, and overflow drop tracking.
- Declarative syscall anomaly containment policy engine (network egress restrictions, sensitive file access freezes, binary execution guards, taint correlation).
- Real-time containment executor with automated PID termination triggers, process quarantine, and agent circuit breakers.
- Tamper-evident cryptographic audit ledger with SHA-256 hash chaining and binary Merkle root state proofs.
- FastMCP protocol suite for LLM runtime integration and comprehensive CLI (`agent-telemetry-ebpf`).
- Full automated test suite achieving 100% pass rate.
