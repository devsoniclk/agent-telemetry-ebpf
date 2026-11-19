"""Unit tests for agent_telemetry_ebpf.audit."""

from agent_telemetry_ebpf.audit import ForensicAuditLedger, GENESIS_HASH
from agent_telemetry_ebpf.types import ProcessContext, SyscallType, TelemetryRecord

def make_record(seq: int = 1) -> TelemetryRecord:
    proc = ProcessContext(pid=100 + seq, comm="worker")
    return TelemetryRecord(
        event_id=f"audit-ev-{seq}",
        seq_num=seq,
        timestamp_ns=1000 + seq,
        syscall=SyscallType.OPENAT,
        probe_type=None,
        process=proc,
        args={"path": f"/file_{seq}"},
    )

def test_audit_hash_chain_append():
    ledger = ForensicAuditLedger()
    assert ledger.latest_hash == GENESIS_HASH
    assert ledger.entry_count == 0

    e1 = ledger.append(make_record(1))
    assert e1.prev_hash == GENESIS_HASH
    assert len(e1.current_hash) == 64
    assert ledger.latest_hash == e1.current_hash
    assert ledger.entry_count == 1

    e2 = ledger.append(make_record(2))
    assert e2.prev_hash == e1.current_hash
    assert ledger.entry_count == 2

    # Verify integrity
    valid, err = ledger.verify_integrity()
    assert valid is True
    assert err is None

def test_audit_tamper_detection():
    ledger = ForensicAuditLedger()
    for i in range(1, 5):
        ledger.append(make_record(i))

    valid, _ = ledger.verify_integrity()
    assert valid is True

    # Tamper with an internal entry's digest
    ledger._entries[1].record_digest = "tampered_digest_value_here"
    valid_tampered, err = ledger.verify_integrity()
    assert valid_tampered is False
    assert "Tampered hash at index 1" in err

def test_merkle_root_and_proofs():
    ledger = ForensicAuditLedger()
    for i in range(1, 9):
        ledger.append(make_record(i))

    root = ledger.compute_merkle_root()
    assert len(root) == 64

    # Generate proof for index 3
    proof = ledger.generate_merkle_proof(3)
    assert proof is not None
    assert proof.leaf_index == 3
    assert proof.root_hash == root
    assert proof.verify() is True

    # Check out-of-bounds proof
    assert ledger.generate_merkle_proof(99) is None

def test_export_dossier():
    ledger = ForensicAuditLedger()
    ledger.append(make_record(1))
    dossier = ledger.export_dossier()
    assert dossier["total_entries"] == 1
    assert dossier["chain_valid"] is True
    assert len(dossier["merkle_root"]) == 64
