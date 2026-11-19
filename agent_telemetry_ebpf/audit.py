"""
Forensic cryptographic audit ledger with SHA-256 hash chaining and Merkle proofs.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from agent_telemetry_ebpf.types import TelemetryRecord

GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"


@dataclass
class AuditEntry:
    """Entry in the hash-chained audit log."""
    seq_num: int
    event_id: str
    record_digest: str
    prev_hash: str
    current_hash: str
    timestamp_ns: int = field(default_factory=time.perf_counter_ns)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq_num": self.seq_num,
            "event_id": self.event_id,
            "record_digest": self.record_digest,
            "prev_hash": self.prev_hash,
            "current_hash": self.current_hash,
            "timestamp_ns": self.timestamp_ns,
        }


@dataclass
class MerkleProof:
    """Inclusion proof for an audit entry within a Merkle tree."""
    leaf_hash: str
    leaf_index: int
    root_hash: str
    audit_path: List[Tuple[str, str]]  # list of (direction, sibling_hash)

    def verify(self) -> bool:
        """Verifies if the proof recalculates to root_hash."""
        current = self.leaf_hash
        for direction, sibling in self.audit_path:
            if direction == "left":
                combined = sibling + current
            else:
                combined = current + sibling
            current = hashlib.sha256(combined.encode("utf-8")).hexdigest()
        return current == self.root_hash


class ForensicAuditLedger:
    """
    Maintains a tamper-evident audit ledger of telemetry events using
    sequential SHA-256 chaining and binary Merkle trees.
    """

    def __init__(self) -> None:
        self._entries: List[AuditEntry] = []
        self._latest_hash: str = GENESIS_HASH

    @property
    def latest_hash(self) -> str:
        return self._latest_hash

    @property
    def entry_count(self) -> int:
        return len(self._entries)

    def append(self, record: TelemetryRecord) -> AuditEntry:
        """Appends a TelemetryRecord to the hash-chained ledger."""
        record_digest = record.payload_digest or record.compute_digest()
        raw = f"{record.seq_num}:{record.event_id}:{record_digest}:{self._latest_hash}"
        current_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()

        entry = AuditEntry(
            seq_num=record.seq_num,
            event_id=record.event_id,
            record_digest=record_digest,
            prev_hash=self._latest_hash,
            current_hash=current_hash,
            timestamp_ns=record.timestamp_ns,
        )
        self._entries.append(entry)
        self._latest_hash = current_hash
        return entry

    def verify_integrity(self) -> Tuple[bool, Optional[str]]:
        """
        Verifies that every entry links accurately to the predecessor without gaps or modification.
        Returns (True, None) if clean, or (False, error_description) if corrupted.
        """
        if not self._entries:
            return True, None

        expected_prev = GENESIS_HASH
        for i, entry in enumerate(self._entries):
            if entry.prev_hash != expected_prev:
                return False, f"Broken link at index {i} (seq={entry.seq_num}): expected {expected_prev}, got {entry.prev_hash}"

            raw = f"{entry.seq_num}:{entry.event_id}:{entry.record_digest}:{entry.prev_hash}"
            expected_current = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            if entry.current_hash != expected_current:
                return False, f"Tampered hash at index {i} (seq={entry.seq_num}): expected {expected_current}, got {entry.current_hash}"

            expected_prev = entry.current_hash

        return True, None

    def compute_merkle_root(self) -> str:
        """Computes binary Merkle tree root over all current audit entry digests."""
        if not self._entries:
            return GENESIS_HASH

        leaves = [entry.current_hash for entry in self._entries]
        return self._build_merkle_root(leaves)

    @staticmethod
    def _build_merkle_root(nodes: List[str]) -> str:
        if not nodes:
            return GENESIS_HASH
        if len(nodes) == 1:
            return nodes[0]

        next_level: List[str] = []
        for i in range(0, len(nodes), 2):
            left = nodes[i]
            right = nodes[i + 1] if i + 1 < len(nodes) else left
            combined = hashlib.sha256((left + right).encode("utf-8")).hexdigest()
            next_level.append(combined)

        return ForensicAuditLedger._build_merkle_root(next_level)

    def generate_merkle_proof(self, index: int) -> Optional[MerkleProof]:
        """Generates an inclusion proof for the entry at the given index."""
        if index < 0 or index >= len(self._entries):
            return None

        leaves = [entry.current_hash for entry in self._entries]
        root_hash = self.compute_merkle_root()

        audit_path: List[Tuple[str, str]] = []
        current_idx = index
        current_level = list(leaves)

        while len(current_level) > 1:
            next_level: List[str] = []
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                right = current_level[i + 1] if i + 1 < len(current_level) else left

                if i == current_idx or i + 1 == current_idx:
                    if current_idx % 2 == 0:
                        audit_path.append(("right", right))
                    else:
                        audit_path.append(("left", left))

                combined = hashlib.sha256((left + right).encode("utf-8")).hexdigest()
                next_level.append(combined)

            current_idx //= 2
            current_level = next_level

        return MerkleProof(
            leaf_hash=leaves[index],
            leaf_index=index,
            root_hash=root_hash,
            audit_path=audit_path,
        )

    def export_dossier(self) -> Dict[str, Any]:
        """Exports full forensic cryptographic dossier."""
        valid, err = self.verify_integrity()
        return {
            "total_entries": len(self._entries),
            "merkle_root": self.compute_merkle_root(),
            "latest_chain_hash": self._latest_hash,
            "chain_valid": valid,
            "integrity_error": err,
            "entries": [e.to_dict() for e in self._entries],
        }
