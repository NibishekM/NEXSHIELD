"""Structured data models for the NEXSHIELD Vulnerability Intelligence Engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES: tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Informational")
CONFIDENCE_LEVELS: tuple[str, ...] = ("High", "Medium", "Low")
VERIFICATION_STATUSES: tuple[str, ...] = (
    "verified_vulnerability",
    "potential_vulnerability",
    "exposure_risk",
    "security_observation",
)
FINDING_CATEGORIES: tuple[str, ...] = (
    "cleartext_exposure",
    "sensitive_service_exposure",
    "legacy_protocol_indicator",
    "incomplete_identification",
    "advisory_correlation",
)


@dataclass(frozen=True)
class Finding:
    """Deterministic, evidence-backed security finding."""

    finding_id: str
    scan_id: str
    title: str
    description: str
    category: str
    severity: str
    confidence: str
    verification_status: str
    evidence: str
    affected_ip: str
    affected_port: int | None
    detected_service: str | None
    rule_id: str
    security_impact: str
    remediation: str
    detected_at: str
    severity_rationale: str
    cve_id: str | None = None
    cvss_score: float | None = None
    advisory_source: str | None = None
    advisory_url: str | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity!r}")
        if self.confidence not in CONFIDENCE_LEVELS:
            raise ValueError(f"Invalid confidence: {self.confidence!r}")
        if self.verification_status not in VERIFICATION_STATUSES:
            raise ValueError(f"Invalid verification_status: {self.verification_status!r}")
        if self.category not in FINDING_CATEGORIES:
            raise ValueError(f"Invalid category: {self.category!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AnalysisResult:
    """Aggregated vulnerability intelligence output for a single ScanResult."""

    analysis_id: str
    scan_id: str
    target: str
    scanned_address: str
    scan_status: str
    analyzed_at: str
    advisory_coverage: str
    advisory_record_count: int
    total_findings: int
    severity_counts: dict[str, int]
    verification_counts: dict[str, int]
    overall_risk_level: str
    risk_summary: str
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "scan_id": self.scan_id,
            "target": self.target,
            "scanned_address": self.scanned_address,
            "scan_status": self.scan_status,
            "analyzed_at": self.analyzed_at,
            "advisory_coverage": self.advisory_coverage,
            "advisory_record_count": self.advisory_record_count,
            "total_findings": self.total_findings,
            "severity_counts": dict(self.severity_counts),
            "verification_counts": dict(self.verification_counts),
            "overall_risk_level": self.overall_risk_level,
            "risk_summary": self.risk_summary,
            "findings": [item.to_dict() for item in self.findings],
        }
