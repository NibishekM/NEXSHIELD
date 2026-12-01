"""Deterministic, evidence-backed security detection rules."""

from __future__ import annotations

import hashlib
import re

from app.analyzer.catalog import AdvisoryCatalog
from app.analyzer.models import Finding
from app.analyzer.service_intelligence import extract_fingerprint, sanitize_evidence
from app.scanner.models import PortResult

_CLEARTEXT_AUTH_SERVICES = {"ftp", "telnet"}
_SENSITIVE_DATA_SERVICES = {
    "redis",
    "mysql",
    "postgresql",
    "mongodb",
    "elasticsearch",
    "smb",
    "rdp",
}
_SSH_V1_ONLY_RE = re.compile(r"^SSH-1\.(?!99\b)[1-9]\d*-\S+", re.IGNORECASE)
_SSH_V199_RE = re.compile(r"^SSH-1\.99-\S+", re.IGNORECASE)


def make_finding_id(
    scan_id: str,
    rule_id: str,
    affected_ip: str,
    affected_port: int | None,
    service: str | None,
    cve_id: str = "",
) -> str:
    """Compute a deterministic 12-character finding identifier."""
    raw = f"{scan_id}|{rule_id}|{affected_ip}|{affected_port or ''}|{service or ''}|{cve_id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def evaluate_port_result(
    *,
    scan_id: str,
    affected_ip: str,
    port_result: PortResult,
    detected_at: str,
    catalog: AdvisoryCatalog,
) -> list[Finding]:
    """Evaluate all conservative detection rules against a single PortResult."""
    if port_result.state != "open":
        return []

    findings: list[Finding] = []
    service = (port_result.service or "unknown").lower()
    port = port_result.port
    fp = extract_fingerprint(service, port_result.banner)
    evidence_str = sanitize_evidence(
        f"Port {port}/tcp open; service={service}"
        + (f"; banner={fp.sanitized_banner}" if fp.sanitized_banner else "")
    )

    # Rule A: Cleartext protocol exposure
    if service in _CLEARTEXT_AUTH_SERVICES:
        rule_id = "NEX-RULE-001"
        findings.append(
            Finding(
                finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service),
                scan_id=scan_id,
                title=f"Cleartext {service.upper()} Service Exposure",
                description=f"Observed {service.upper()} protocol banner on port {port}/tcp.",
                category="cleartext_exposure",
                severity="Medium",
                confidence="High",
                verification_status="exposure_risk",
                evidence=evidence_str,
                affected_ip=affected_ip,
                affected_port=port,
                detected_service=service,
                rule_id=rule_id,
                security_impact=(
                    f"{service.upper()} transmits authentication credentials and session data in "
                    "cleartext, exposing them to network interception."
                ),
                remediation=(
                    f"Disable {service.upper()} or replace it with an encrypted alternative "
                    "(such as SFTP or SSH) and restrict network access."
                ),
                detected_at=detected_at,
                severity_rationale="Medium severity assigned due to confirmed cleartext protocol exposure.",
            )
        )
    elif service == "http":
        rule_id = "NEX-RULE-001"
        findings.append(
            Finding(
                finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service),
                scan_id=scan_id,
                title="Unencrypted HTTP Service Exposure",
                description=f"Observed plaintext HTTP response on port {port}/tcp.",
                category="cleartext_exposure",
                severity="Low",
                confidence="High",
                verification_status="exposure_risk",
                evidence=evidence_str,
                affected_ip=affected_ip,
                affected_port=port,
                detected_service=service,
                rule_id=rule_id,
                security_impact=(
                    "Plaintext HTTP lacks transport encryption, allowing traffic inspection or "
                    "tampering on untrusted networks."
                ),
                remediation="Serve application traffic over TLS (HTTPS) and redirect plaintext HTTP.",
                detected_at=detected_at,
                severity_rationale="Low severity assigned for unencrypted HTTP exposure without verified exploit.",
            )
        )

    # Rule B: Sensitive service exposure
    if service in _SENSITIVE_DATA_SERVICES:
        rule_id = "NEX-RULE-002"
        findings.append(
            Finding(
                finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service),
                scan_id=scan_id,
                title=f"Accessible {service.upper()} Service Exposure",
                description=(
                    f"Confirmed {service.upper()} service is reachable on port {port}/tcp. "
                    "Reachability alone does not prove authentication is disabled."
                ),
                category="sensitive_service_exposure",
                severity="Medium",
                confidence="High",
                verification_status="exposure_risk",
                evidence=evidence_str,
                affected_ip=affected_ip,
                affected_port=port,
                detected_service=service,
                rule_id=rule_id,
                security_impact=(
                    f"Exposed {service.upper()} services increase attack surface if network "
                    "allowlisting, TLS, or strong authentication are not enforced."
                ),
                remediation=(
                    f"Bind {service.upper()} to loopback or private management interfaces only, "
                    "enforce authentication, and restrict access via firewall rules."
                ),
                detected_at=detected_at,
                severity_rationale=(
                    "Medium severity assigned for sensitive service reachability; authentication state "
                    "was not tested."
                ),
            )
        )
    elif service == "ssh":
        rule_id = "NEX-RULE-002"
        findings.append(
            Finding(
                finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service),
                scan_id=scan_id,
                title="SSH Administrative Service Accessible",
                description=f"Observed SSH service banner on port {port}/tcp.",
                category="sensitive_service_exposure",
                severity="Informational",
                confidence="High",
                verification_status="security_observation",
                evidence=evidence_str,
                affected_ip=affected_ip,
                affected_port=port,
                detected_service=service,
                rule_id=rule_id,
                security_impact=(
                    "SSH provides encrypted remote administration but should be restricted to "
                    "authorized networks and key-based authentication."
                ),
                remediation="Enforce key-based authentication, disable root password login, and restrict source IPs.",
                detected_at=detected_at,
                severity_rationale="Informational observation; SSH is encrypted and expected on managed hosts.",
            )
        )

    # Rule C: Legacy protocol indicators (from actual banner only)
    if service == "ssh" and fp.sanitized_banner and _SSH_V1_ONLY_RE.match(fp.sanitized_banner):
        rule_id = "NEX-RULE-003"
        findings.append(
            Finding(
                finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service, "sshv1"),
                scan_id=scan_id,
                title="Legacy SSHv1 Protocol Banner Indicator",
                description=(
                    f"SSH banner on port {port}/tcp advertises legacy SSHv1 ({fp.sanitized_banner}). "
                    "A passive banner alone does not prove successful SSHv1 protocol negotiation."
                ),
                category="legacy_protocol_indicator",
                severity="Medium",
                confidence="Medium",
                verification_status="exposure_risk",
                evidence=evidence_str,
                affected_ip=affected_ip,
                affected_port=port,
                detected_service=service,
                rule_id=rule_id,
                security_impact=(
                    "SSHv1 has known cryptographic weaknesses that may permit session hijacking "
                    "and MitM attacks if SSHv1 negotiation is actually enabled."
                ),
                remediation="Verify SSHv1 is disabled and enforce SSH-2.0 exclusively.",
                detected_at=detected_at,
                severity_rationale=(
                    "Medium severity and Medium confidence assigned because passive banner evidence "
                    "indicates legacy SSHv1 without handshake verification."
                ),
            )
        )
    elif service == "ssh" and fp.sanitized_banner and _SSH_V199_RE.match(fp.sanitized_banner):
        rule_id = "NEX-RULE-003"
        findings.append(
            Finding(
                finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service, "sshv199"),
                scan_id=scan_id,
                title="SSH-1.99 Dual-Protocol Compatibility Banner Observed",
                description=(
                    f"SSH banner on port {port}/tcp advertises SSH-1.99 ({fp.sanitized_banner}), "
                    "indicating compatibility with SSHv1 and SSHv2. SSHv1 support should be "
                    "independently verified as disabled."
                ),
                category="legacy_protocol_indicator",
                severity="Informational",
                confidence="Medium",
                verification_status="security_observation",
                evidence=evidence_str,
                affected_ip=affected_ip,
                affected_port=port,
                detected_service=service,
                rule_id=rule_id,
                security_impact=(
                    "Servers advertising SSH-1.99 may accept legacy SSHv1 connections if not "
                    "explicitly restricted to SSHv2."
                ),
                remediation="Confirm SSHv1 is disabled in sshd configuration and prefer an SSH-2.0 banner.",
                detected_at=detected_at,
                severity_rationale=(
                    "Informational observation; SSH-1.99 indicates dual-protocol compatibility "
                    "rather than a confirmed SSHv1-only exposure."
                ),
            )
        )
    elif service == "http" and fp.sanitized_banner.upper().startswith("HTTP/1.0"):
        rule_id = "NEX-RULE-003"
        findings.append(
            Finding(
                finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service, "http10"),
                scan_id=scan_id,
                title="Legacy HTTP/1.0 Protocol Response",
                description=f"Service on port {port}/tcp responded with HTTP/1.0.",
                category="legacy_protocol_indicator",
                severity="Informational",
                confidence="Medium",
                verification_status="security_observation",
                evidence=evidence_str,
                affected_ip=affected_ip,
                affected_port=port,
                detected_service=service,
                rule_id=rule_id,
                security_impact="HTTP/1.0 lacks modern host-header semantics and persistent connection controls.",
                remediation="Verify whether an updated HTTP/1.1 or HTTP/2+ server configuration is appropriate.",
                detected_at=detected_at,
                severity_rationale="Informational observation; HTTP/1.0 response alone is not a vulnerability.",
            )
        )

    # Rule D: Incomplete service identification
    if service == "unknown":
        rule_id = "NEX-RULE-004"
        findings.append(
            Finding(
                finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service),
                scan_id=scan_id,
                title=f"Unidentified Open TCP Port ({port}/tcp)",
                description=f"Port {port}/tcp accepted a connection, but protocol identification was inconclusive.",
                category="incomplete_identification",
                severity="Informational",
                confidence="Low",
                verification_status="security_observation",
                evidence=evidence_str,
                affected_ip=affected_ip,
                affected_port=port,
                detected_service="unknown",
                rule_id=rule_id,
                security_impact="An unidentified listener may represent an undocumented or TLS-wrapped service.",
                remediation="Verify the owning process locally and confirm whether the port should remain exposed.",
                detected_at=detected_at,
                severity_rationale="Informational observation; open port without confirmed service is not a vulnerability.",
            )
        )

    # Rule E: Advisory correlation (strictly when local catalog has verified records)
    if fp.product and fp.version and catalog.record_count > 0:
        for match in catalog.match(fp.product, fp.version):
            rec = match.record
            rule_id = "NEX-RULE-005"
            findings.append(
                Finding(
                    finding_id=make_finding_id(scan_id, rule_id, affected_ip, port, service, rec.cve_id),
                    scan_id=scan_id,
                    title=f"Potential Advisory Match: {rec.cve_id} ({rec.product})",
                    description=(
                        f"Banner version {fp.product} {match.matched_version} falls within advisory range "
                        f"for {rec.cve_id}. Banner strings alone do not confirm unpatched status."
                    ),
                    category="advisory_correlation",
                    severity=rec.severity,
                    confidence="Low",
                    verification_status="potential_vulnerability",
                    evidence=evidence_str,
                    affected_ip=affected_ip,
                    affected_port=port,
                    detected_service=service,
                    rule_id=rule_id,
                    security_impact=rec.summary,
                    remediation=rec.remediation,
                    detected_at=detected_at,
                    severity_rationale=(
                        f"{rec.severity} severity inherited from advisory {rec.cve_id}; "
                        "confidence remains Low because banner versions may include backported patches."
                    ),
                    cve_id=rec.cve_id,
                    cvss_score=rec.cvss_score,
                    advisory_source=rec.source,
                    advisory_url=rec.reference_url,
                )
            )

    return findings
