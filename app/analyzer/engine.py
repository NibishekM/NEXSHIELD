"""Vulnerability intelligence orchestration and bounded in-memory analysis store."""

from __future__ import annotations

import hashlib
import logging
import threading
from collections import OrderedDict
from datetime import datetime, timezone

from app.analyzer.catalog import AdvisoryCatalog
from app.analyzer.models import (
    SEVERITIES,
    VERIFICATION_STATUSES,
    AnalysisResult,
    Finding,
)
from app.analyzer.rules import evaluate_port_result
from app.scanner.models import ScanResult

logger = logging.getLogger("nexshield.analyzer")


class AnalysisEngine:
    """Consumes ScanResult objects and produces deterministic, evidence-backed findings.

    Note: Analysis results are stored in memory only (bounded by max_history)
    and are not persisted across application restarts.
    """

    def __init__(
        self,
        *,
        catalog: AdvisoryCatalog | None = None,
        max_history: int = 50,
    ) -> None:
        self.catalog = catalog or AdvisoryCatalog()
        self.max_history = max_history
        self._lock = threading.Lock()
        self._history: OrderedDict[str, AnalysisResult] = OrderedDict()

    def get_analysis(self, scan_id: str) -> AnalysisResult | None:
        """Retrieve a stored AnalysisResult by scan ID."""
        with self._lock:
            return self._history.get(scan_id)

    def get_finding(self, scan_id: str, finding_id: str) -> Finding | None:
        """Retrieve a specific Finding from a stored AnalysisResult."""
        analysis = self.get_analysis(scan_id)
        if analysis is None:
            return None
        for finding in analysis.findings:
            if finding.finding_id == finding_id:
                return finding
        return None

    def _store_analysis(self, result: AnalysisResult) -> None:
        with self._lock:
            self._history[result.scan_id] = result
            while len(self._history) > self.max_history:
                self._history.popitem(last=False)

    def analyze_scan(self, scan: ScanResult) -> AnalysisResult:
        """Analyze a ScanResult and produce a structured, deterministic AnalysisResult."""
        analyzed_at = datetime.now(timezone.utc).isoformat()
        analysis_id = hashlib.sha256(f"analysis|{scan.scan_id}".encode("utf-8")).hexdigest()[:12]

        collected: list[Finding] = []
        seen_ids: set[str] = set()

        for port_res in sorted(scan.port_results, key=lambda r: r.port):
            port_findings = evaluate_port_result(
                scan_id=scan.scan_id,
                affected_ip=scan.scanned_address,
                port_result=port_res,
                detected_at=analyzed_at,
                catalog=self.catalog,
            )
            for item in port_findings:
                if item.finding_id not in seen_ids:
                    seen_ids.add(item.finding_id)
                    collected.append(item)

        severity_counts = {sev: 0 for sev in SEVERITIES}
        verification_counts = {status: 0 for status in VERIFICATION_STATUSES}
        for item in collected:
            severity_counts[item.severity] += 1
            verification_counts[item.verification_status] += 1

        overall_risk = "None"
        for sev in SEVERITIES:
            if severity_counts[sev] > 0:
                overall_risk = sev
                break

        coverage_note = (
            "Advisory correlation unavailable (no local CVE feed loaded)."
            if self.catalog.record_count == 0
            else f"Evaluated against {self.catalog.record_count} local advisory record(s)."
        )
        scan_note = (
            f"Scan ended with status '{scan.status}'; findings reflect partial coverage only. "
            if scan.status in {"timed_out", "cancelled"}
            else ""
        )
        risk_summary = (
            f"{scan_note}Derived {len(collected)} finding(s) across {scan.total_ports_checked} "
            f"checked port(s); highest severity={overall_risk}. {coverage_note}"
        )

        result = AnalysisResult(
            analysis_id=analysis_id,
            scan_id=scan.scan_id,
            target=scan.target,
            scanned_address=scan.scanned_address,
            scan_status=scan.status,
            analyzed_at=analyzed_at,
            advisory_coverage=self.catalog.coverage_status,
            advisory_record_count=self.catalog.record_count,
            total_findings=len(collected),
            severity_counts=severity_counts,
            verification_counts=verification_counts,
            overall_risk_level=overall_risk,
            risk_summary=risk_summary,
            findings=tuple(collected),
        )
        self._store_analysis(result)

        logger.info(
            "Scan analyzed: scan_id=%s total_findings=%d overall_risk=%s advisory_coverage=%s",
            scan.scan_id,
            result.total_findings,
            overall_risk,
            result.advisory_coverage,
        )
        return result
