"""Structured data models for the NEXSHIELD core scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class TargetValidationResult:
    """Outcome of strict target authorization and DNS validation."""

    valid: bool
    normalized_target: str | None = None
    resolved_addresses: tuple[str, ...] = ()
    error_code: str | None = None
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "normalized_target": self.normalized_target,
            "resolved_addresses": list(self.resolved_addresses),
            "error_code": self.error_code,
            "message": self.message,
        }


@dataclass(frozen=True)
class PortValidationResult:
    """Outcome of port list/range validation."""

    valid: bool
    ports: tuple[int, ...] = ()
    error_code: str | None = None
    message: str = ""


@dataclass(frozen=True)
class ServiceIdentification:
    """Conservative protocol identification result."""

    service: str = "unknown"
    confidence: str = "inconclusive"  # "confirmed" | "inconclusive"
    banner: str | None = None
    evidence: str = ""


@dataclass(frozen=True)
class PortResult:
    """Result of probing a single TCP port."""

    port: int
    protocol: str
    state: str  # "open" | "closed" | "filtered_or_unreachable" | "error"
    service: str = "unknown"
    banner: str | None = None
    evidence: str = ""
    duration_ms: float = 0.0
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    """Aggregated result of a controlled NEXSHIELD TCP scan."""

    scan_id: str
    target: str
    validated_addresses: tuple[str, ...]
    scanned_address: str
    status: str  # "completed" | "timed_out" | "cancelled" | "failed"
    started_at: str
    completed_at: str
    duration_ms: float
    requested_ports: tuple[int, ...]
    total_ports_checked: int
    open_count: int
    closed_count: int
    filtered_or_unreachable_count: int
    error_count: int
    port_results: tuple[PortResult, ...] = field(default_factory=tuple)
    error_summary: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "validated_addresses": list(self.validated_addresses),
            "scanned_address": self.scanned_address,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_ms": self.duration_ms,
            "requested_ports": list(self.requested_ports),
            "total_ports_checked": self.total_ports_checked,
            "open_count": self.open_count,
            "closed_count": self.closed_count,
            "filtered_or_unreachable_count": self.filtered_or_unreachable_count,
            "error_count": self.error_count,
            "port_results": [item.to_dict() for item in self.port_results],
            "error_summary": self.error_summary,
        }
