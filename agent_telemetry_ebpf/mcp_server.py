"""
FastMCP stdio server exposing agent-telemetry-ebpf tools over JSON-RPC 2.0.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from agent_telemetry_ebpf.engine import TelemetryEngine
from agent_telemetry_ebpf.types import (
    ActionType,
    EventSeverity,
    ProbeType,
    ProcessContext,
    SyscallType,
    TelemetryRecord,
)

SERVER_NAME = "agent-telemetry-ebpf"
SERVER_VERSION = "0.1.0"


class MCPServer:
    """Stdio JSON-RPC FastMCP server for agent telemetry."""

    def __init__(self, engine: Optional[TelemetryEngine] = None) -> None:
        self.engine = engine or TelemetryEngine()

    def get_tool_definitions(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "telemetry_probe_status",
                "description": "Inspect active eBPF probe status, attached tracepoints, ringbuffer capacity, and event drop rates.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
            },
            {
                "name": "telemetry_attach_probe",
                "description": "Attach a kernel eBPF probe or tracepoint to monitor syscalls of an agent process.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "syscall": {"type": "string", "description": "Syscall name (e.g. execve, openat, connect, bind, mprotect)"},
                        "probe_type": {"type": "string", "enum": ["kprobe", "kretprobe", "tracepoint", "uprobe"], "default": "tracepoint"},
                        "target_pid": {"type": "integer", "description": "Optional target process PID"},
                        "target_agent_id": {"type": "string", "description": "Optional target agent identity identifier"},
                    },
                    "required": ["syscall"],
                },
            },
            {
                "name": "telemetry_query_events",
                "description": "Query live or historical telemetry records from the zero-copy ringbuffer.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "pid": {"type": "integer", "description": "Filter by process PID"},
                        "agent_id": {"type": "string", "description": "Filter by agent ID"},
                        "syscall": {"type": "string", "description": "Filter by syscall type"},
                        "severity": {"type": "string", "enum": ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                        "action": {"type": "string", "enum": ["ALLOW", "LOG", "QUARANTINE", "BLOCK", "FREEZE", "TERMINATE_PID"]},
                        "limit": {"type": "integer", "default": 50},
                    },
                },
            },
            {
                "name": "telemetry_evaluate_policy",
                "description": "Evaluate declarative security policies against a hypothetical or observed syscall event.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "syscall": {"type": "string", "description": "Syscall name (e.g. connect, openat, execve)"},
                        "pid": {"type": "integer", "default": 1001},
                        "comm": {"type": "string", "default": "tool-worker"},
                        "args": {"type": "object", "description": "Syscall arguments dictionary (e.g. ip, port, pathname, filename)"},
                    },
                    "required": ["syscall", "args"],
                },
            },
            {
                "name": "telemetry_enforce_containment",
                "description": "Enforce immediate anomaly containment action on a target PID (quarantine, freeze, terminate).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "pid": {"type": "integer", "description": "Target process PID"},
                        "action": {"type": "string", "enum": ["QUARANTINE", "FREEZE", "TERMINATE_PID", "BLOCK"]},
                        "reason": {"type": "string", "description": "Security justification for containment intervention"},
                        "agent_id": {"type": "string", "description": "Optional agent identity identifier to trip circuit breaker"},
                    },
                    "required": ["pid", "action", "reason"],
                },
            },
            {
                "name": "telemetry_generate_audit_report",
                "description": "Generate comprehensive cryptographic SHA-256 hash-chained audit dossier and Merkle state root.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
            },
        ]

    def handle_call(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Routes MCP tool execution."""
        if name == "telemetry_probe_status":
            probes = [
                {
                    "probe_id": p.probe_id,
                    "syscall": p.syscall.value,
                    "probe_type": p.probe_type.value,
                    "target_pid": p.target_pid,
                    "target_agent_id": p.target_agent_id,
                    "enabled": p.enabled,
                    "events_captured": p.events_captured,
                }
                for p in self.engine.list_probes()
            ]
            return {
                "active_probes": probes,
                "metrics": self.engine.get_metrics(),
            }

        elif name == "telemetry_attach_probe":
            syscall_str = arguments["syscall"]
            syscall = SyscallType(syscall_str)
            probe_type = ProbeType(arguments.get("probe_type", "tracepoint"))
            target_pid = arguments.get("target_pid")
            target_agent = arguments.get("target_agent_id")
            reg = self.engine.attach_probe(syscall, probe_type, target_pid, target_agent)
            return {
                "success": True,
                "probe_id": reg.probe_id,
                "syscall": reg.syscall.value,
                "probe_type": reg.probe_type.value,
            }

        elif name == "telemetry_query_events":
            pid = arguments.get("pid")
            agent_id = arguments.get("agent_id")
            syscall = SyscallType(arguments["syscall"]) if arguments.get("syscall") else None
            severity = EventSeverity(arguments["severity"]) if arguments.get("severity") else None
            action = ActionType(arguments["action"]) if arguments.get("action") else None
            limit = int(arguments.get("limit", 50))

            events = self.engine.query_events(
                pid=pid,
                agent_id=agent_id,
                syscall=syscall,
                severity=severity,
                action=action,
                limit=limit,
            )
            return {
                "count": len(events),
                "events": [e.to_dict() for e in events],
            }

        elif name == "telemetry_evaluate_policy":
            syscall = SyscallType(arguments["syscall"])
            pid = int(arguments.get("pid", 1001))
            comm = str(arguments.get("comm", "tool-worker"))
            args = arguments.get("args", {})

            rec = TelemetryRecord(
                event_id="eval-preview",
                seq_num=0,
                timestamp_ns=0,
                syscall=syscall,
                probe_type=ProbeType.TRACEPOINT,
                process=ProcessContext(pid=pid, comm=comm),
                args=args,
            )
            eval_res = self.engine.evaluate_policy(rec)
            return eval_res.to_dict()

        elif name == "telemetry_enforce_containment":
            pid = int(arguments["pid"])
            action = ActionType(arguments["action"])
            reason = str(arguments["reason"])
            agent_id = arguments.get("agent_id")
            record = self.engine.enforce_containment(pid, action, reason, agent_id)
            return record.to_dict()

        elif name == "telemetry_generate_audit_report":
            return self.engine.generate_audit_report()

        else:
            raise ValueError(f"Unknown MCP tool: {name}")

    def run_stdio(self) -> None:
        """Runs the JSON-RPC stdio loop."""
        for line in sys.stdin:
            if not line.strip():
                continue
            try:
                request = json.loads(line)
                req_id = request.get("id")
                method = request.get("method")

                if method == "tools/list":
                    response = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"tools": self.get_tool_definitions()},
                    }
                elif method == "tools/call":
                    params = request.get("params", {})
                    name = params.get("name")
                    arguments = params.get("arguments", {})
                    result = self.handle_call(name, arguments)
                    response = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]},
                    }
                elif method == "initialize":
                    response = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                        },
                    }
                else:
                    response = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Method not found: {method}"},
                    }
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()
            except Exception as e:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32603, "message": str(e)},
                }
                sys.stdout.write(json.dumps(err_resp) + "\n")
                sys.stdout.flush()
