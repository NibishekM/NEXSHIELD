"""Read-only illustrative Demo Mode data source for NEXSHIELD."""

from __future__ import annotations

from functools import lru_cache

from flask import current_app, has_request_context, session

from app.analyzer.catalog import AdvisoryCatalog
from app.analyzer.engine import AnalysisEngine
from app.analyzer.models import AnalysisResult, Finding
from app.scanner.models import PortResult, ScanResult


def is_demo_mode() -> bool:
    """Return True when the current Flask session has Demo Mode enabled."""
    if not has_request_context():
        return False
    return bool(session.get("demo_mode", False))


@lru_cache(maxsize=1)
def _build_demo_dataset() -> tuple[tuple[ScanResult, ...], dict[str, AnalysisResult]]:
    """Build deterministic illustrative scans and run them through AnalysisEngine."""
    sample_scans = (
        ScanResult(
            scan_id="d00000000001",
            target="192.168.56.10",
            validated_addresses=("192.168.56.10",),
            scanned_address="192.168.56.10",
            status="completed",
            started_at="2026-12-01T09:00:00+00:00",
            completed_at="2026-12-01T09:00:01+00:00",
            duration_ms=412.5,
            requested_ports=(22, 80, 443, 3306),
            total_ports_checked=4,
            open_count=3,
            closed_count=1,
            filtered_or_unreachable_count=0,
            error_count=0,
            port_results=(
                PortResult(
                    port=22,
                    protocol="tcp",
                    state="open",
                    service="ssh",
                    banner="SSH-2.0-OpenSSH_9.6 [DEMO SAMPLE]",
                    evidence="TCP connect succeeded; SSH-2.0 protocol banner observed.",
                    duration_ms=48.2,
                ),
                PortResult(
                    port=80,
                    protocol="tcp",
                    state="open",
                    service="http",
                    banner="HTTP/1.1 200 OK Server: nginx/1.24.0 [DEMO SAMPLE]",
                    evidence="TCP connect succeeded; plaintext HTTP/1.1 status line observed.",
                    duration_ms=61.4,
                ),
                PortResult(
                    port=443,
                    protocol="tcp",
                    state="closed",
                    service="unknown",
                    banner="",
                    evidence="TCP connection refused by host.",
                    duration_ms=19.8,
                ),
                PortResult(
                    port=3306,
                    protocol="tcp",
                    state="open",
                    service="mysql",
                    banner="5.7.44-MySQL [DEMO SAMPLE]",
                    evidence="TCP connect succeeded; MySQL handshake banner observed.",
                    duration_ms=54.1,
                ),
            ),
        ),
        ScanResult(
            scan_id="d00000000002",
            target="10.10.20.15",
            validated_addresses=("10.10.20.15",),
            scanned_address="10.10.20.15",
            status="completed",
            started_at="2026-12-01T08:30:00+00:00",
            completed_at="2026-12-01T08:30:01+00:00",
            duration_ms=358.0,
            requested_ports=(21, 5432, 8080),
            total_ports_checked=3,
            open_count=2,
            closed_count=1,
            filtered_or_unreachable_count=0,
            error_count=0,
            port_results=(
                PortResult(
                    port=21,
                    protocol="tcp",
                    state="open",
                    service="ftp",
                    banner="220 (vsFTPd 3.0.5) [DEMO SAMPLE]",
                    evidence="TCP connect succeeded; cleartext FTP greeting observed.",
                    duration_ms=44.0,
                ),
                PortResult(
                    port=5432,
                    protocol="tcp",
                    state="closed",
                    service="unknown",
                    banner="",
                    evidence="TCP connection refused by host.",
                    duration_ms=17.5,
                ),
                PortResult(
                    port=8080,
                    protocol="tcp",
                    state="open",
                    service="http",
                    banner="HTTP/1.0 200 OK Server: SimpleHTTP/0.6 [DEMO SAMPLE]",
                    evidence="TCP connect succeeded; legacy HTTP/1.0 response observed.",
                    duration_ms=52.3,
                ),
            ),
        ),
    )

    engine = AnalysisEngine()
    analyses: dict[str, AnalysisResult] = {}
    for scan in sample_scans:
        analyses[scan.scan_id] = engine.analyze_scan(scan)
    return sample_scans, analyses


class DemoScanStore:
    """Read-only scan store interface mirroring ScanEngine read methods."""

    def list_scans(self) -> list[ScanResult]:
        scans, _ = _build_demo_dataset()
        return list(scans)

    def get_scan(self, scan_id: str) -> ScanResult | None:
        scans, _ = _build_demo_dataset()
        return next((s for s in scans if s.scan_id == scan_id), None)


class DemoAnalysisStore:
    """Read-only analysis store interface mirroring AnalysisEngine read methods."""

    def __init__(self) -> None:
        self.catalog = AdvisoryCatalog()

    def get_analysis(self, scan_id: str) -> AnalysisResult | None:
        _, analyses = _build_demo_dataset()
        return analyses.get(scan_id)

    def get_finding(self, scan_id: str, finding_id: str) -> Finding | None:
        analysis = self.get_analysis(scan_id)
        if analysis is None:
            return None
        return next((f for f in analysis.findings if f.finding_id == finding_id), None)


_DEMO_SCAN_STORE = DemoScanStore()
_DEMO_ANALYSIS_STORE = DemoAnalysisStore()


def get_active_stores():
    """Return (scan_store, analysis_store) for the active Live or Demo mode."""
    if is_demo_mode():
        return _DEMO_SCAN_STORE, _DEMO_ANALYSIS_STORE
    return (
        current_app.extensions["scan_engine"],
        current_app.extensions["analysis_engine"],
    )
