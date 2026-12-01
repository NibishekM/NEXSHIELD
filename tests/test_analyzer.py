"""Phase 4 automated tests for NEXSHIELD Vulnerability Intelligence & Findings Engine.

All tests use synthetic ScanResult fixtures or local loopback sockets.
No external network requests or public targets are ever used.
"""

from __future__ import annotations

import socket
import threading

import pytest

from app import create_app
from app.analyzer import (
    AdvisoryCatalog,
    AdvisoryRecord,
    AnalysisEngine,
    Finding,
    extract_fingerprint,
    parse_version_tuple,
    sanitize_evidence,
)
from app.scanner.models import PortResult, ScanResult


def _make_scan(
    *,
    scan_id: str = "a1b2c3d4e5f6",
    status: str = "completed",
    port_results: tuple[PortResult, ...] = (),
) -> ScanResult:
    return ScanResult(
        scan_id=scan_id,
        target="127.0.0.1",
        validated_addresses=("127.0.0.1",),
        scanned_address="127.0.0.1",
        status=status,
        started_at="2026-11-29T12:00:00+00:00",
        completed_at="2026-11-29T12:00:01+00:00",
        duration_ms=100.0,
        requested_ports=tuple(r.port for r in port_results),
        total_ports_checked=len(port_results),
        open_count=sum(1 for r in port_results if r.state == "open"),
        closed_count=sum(1 for r in port_results if r.state == "closed"),
        filtered_or_unreachable_count=sum(1 for r in port_results if r.state == "filtered_or_unreachable"),
        error_count=sum(1 for r in port_results if r.state == "error"),
        port_results=port_results,
    )


# ---------------------------------------------------------------------------
# 1. Model Validation & Serialization
# ---------------------------------------------------------------------------

def test_finding_model_validation_and_serialization():
    finding = Finding(
        finding_id="1234567890ab",
        scan_id="a1b2c3d4e5f6",
        title="Test Finding",
        description="Test description",
        category="cleartext_exposure",
        severity="Medium",
        confidence="High",
        verification_status="exposure_risk",
        evidence="Port 21/tcp open",
        affected_ip="127.0.0.1",
        affected_port=21,
        detected_service="ftp",
        rule_id="NEX-RULE-001",
        security_impact="Cleartext credentials",
        remediation="Use SFTP",
        detected_at="2026-11-29T12:00:00+00:00",
        severity_rationale="Cleartext protocol",
    )
    d = finding.to_dict()
    assert d["finding_id"] == "1234567890ab"
    assert d["cve_id"] is None

    with pytest.raises(ValueError, match="Invalid severity"):
        Finding(
            finding_id="1",
            scan_id="2",
            title="t",
            description="d",
            category="cleartext_exposure",
            severity="Extreme",
            confidence="High",
            verification_status="exposure_risk",
            evidence="e",
            affected_ip="127.0.0.1",
            affected_port=21,
            detected_service="ftp",
            rule_id="R",
            security_impact="i",
            remediation="r",
            detected_at="2026-11-29T12:00:00+00:00",
            severity_rationale="s",
        )


# ---------------------------------------------------------------------------
# 2. Detection Rules & False-Positive Prevention
# ---------------------------------------------------------------------------

def test_cleartext_protocol_exposure_and_no_port_guessing():
    scan = _make_scan(
        port_results=(
            PortResult(port=2121, protocol="tcp", state="open", service="ftp", banner="220 vsFTPd 3.0.3"),
            PortResult(port=21, protocol="tcp", state="open", service="unknown", banner=None),
            PortResult(port=8080, protocol="tcp", state="open", service="http", banner="HTTP/1.1 200 OK"),
        )
    )
    analysis = AnalysisEngine().analyze_scan(scan)
    by_port = {f.affected_port: f for f in analysis.findings}

    # Port 2121 with confirmed FTP banner -> cleartext_exposure
    assert by_port[2121].category == "cleartext_exposure"
    assert by_port[2121].severity == "Medium"
    assert by_port[2121].verification_status == "exposure_risk"

    # Port 21 with service='unknown' must NOT be guessed as FTP
    assert by_port[21].category == "incomplete_identification"
    assert by_port[21].detected_service == "unknown"
    assert by_port[21].severity == "Informational"

    # Plain HTTP -> Low cleartext_exposure
    assert by_port[8080].category == "cleartext_exposure"
    assert by_port[8080].severity == "Low"


def test_sensitive_service_exposure_conservative_severity():
    scan = _make_scan(
        port_results=(
            PortResult(port=6379, protocol="tcp", state="open", service="redis", banner="+PONG"),
            PortResult(port=22, protocol="tcp", state="open", service="ssh", banner="SSH-2.0-OpenSSH_9.6"),
        )
    )
    analysis = AnalysisEngine().analyze_scan(scan)
    by_port = {f.affected_port: f for f in analysis.findings}

    assert by_port[6379].category == "sensitive_service_exposure"
    assert by_port[6379].severity == "Medium"
    assert by_port[6379].verification_status == "exposure_risk"

    assert by_port[22].category == "sensitive_service_exposure"
    assert by_port[22].severity == "Informational"
    assert by_port[22].verification_status == "security_observation"


def test_legacy_protocol_indicators_sshv1_vs_sshv199():
    scan = _make_scan(
        port_results=(
            PortResult(port=22, protocol="tcp", state="open", service="ssh", banner="SSH-1.5-OldSSH"),
            PortResult(port=2222, protocol="tcp", state="open", service="ssh", banner="SSH-1.99-OpenSSH_7.4"),
            PortResult(port=2223, protocol="tcp", state="open", service="ssh", banner="SSH-2.0-OpenSSH_9.6"),
            PortResult(port=80, protocol="tcp", state="open", service="http", banner="HTTP/1.0 200 OK"),
        )
    )
    analysis = AnalysisEngine().analyze_scan(scan)
    legacy = [f for f in analysis.findings if f.category == "legacy_protocol_indicator"]

    by_port = {f.affected_port: f for f in legacy}
    assert 22 in by_port
    assert 2222 in by_port
    assert 2223 not in by_port  # SSH-2.0 does not trigger SSH-1 detection
    assert 80 in by_port

    sshv1 = by_port[22]
    assert sshv1.severity == "Medium"
    assert sshv1.confidence == "Medium"
    assert sshv1.verification_status == "exposure_risk"
    assert sshv1.verification_status != "verified_vulnerability"

    sshv199 = by_port[2222]
    assert sshv199.severity == "Informational"
    assert sshv199.verification_status == "security_observation"


@pytest.mark.parametrize("malformed_banner", ["SSH-1.", "SSH-1.0", "SSH-1.0-Test", "hello SSH-1.5-bar"])
def test_ssh1_malformed_or_ambiguous_banners_do_not_trigger(malformed_banner):
    scan = _make_scan(
        port_results=(
            PortResult(port=22, protocol="tcp", state="open", service="ssh", banner=malformed_banner),
        )
    )
    analysis = AnalysisEngine().analyze_scan(scan)
    legacy = [f for f in analysis.findings if f.category == "legacy_protocol_indicator"]
    assert legacy == []


def test_closed_and_filtered_ports_produce_zero_findings():
    scan = _make_scan(
        port_results=(
            PortResult(port=80, protocol="tcp", state="closed"),
            PortResult(port=443, protocol="tcp", state="filtered_or_unreachable"),
        )
    )
    analysis = AnalysisEngine().analyze_scan(scan)
    assert analysis.total_findings == 0
    assert analysis.overall_risk_level == "None"


# ---------------------------------------------------------------------------
# 3. Evidence Sanitization & Fingerprinting
# ---------------------------------------------------------------------------

def test_banner_sanitization_and_ambiguous_version_handling():
    cleaned = sanitize_evidence("Apache/2.4.49\x00\x07\x1b[31m\r\nServer")
    assert "\x00" not in cleaned
    assert "\x07" not in cleaned

    fp_apache = extract_fingerprint("http", "HTTP/1.1 200 OK Server: Apache/2.4.49")
    assert fp_apache.product == "apache_http_server"
    assert fp_apache.version == "2.4.49"
    assert fp_apache.is_ambiguous_version is False

    fp_ambiguous = extract_fingerprint("http", "HTTP/1.1 200 OK Server: CustomProxy")
    assert fp_ambiguous.product is None
    assert fp_ambiguous.version is None
    assert fp_ambiguous.is_ambiguous_version is True


# ---------------------------------------------------------------------------
# 4. CVE / Advisory Catalog & Version Matching
# ---------------------------------------------------------------------------

def test_advisory_catalog_default_empty_and_validation():
    empty_catalog = AdvisoryCatalog()
    assert empty_catalog.record_count == 0
    assert empty_catalog.coverage_status == "unavailable_no_local_feed"
    assert empty_catalog.match("apache_http_server", "2.4.49") == []

    with pytest.raises(ValueError, match="Invalid CVE"):
        AdvisoryRecord(
            cve_id="NOT-A-CVE",
            product="nginx",
            severity="High",
            title="t",
            summary="s",
            remediation="r",
            source="NVD",
            reference_url="https://nvd.nist.gov/",
        )

    with pytest.raises(ValueError, match="Invalid CVSS"):
        AdvisoryRecord(
            cve_id="CVE-2021-41773",
            product="apache_http_server",
            severity="High",
            cvss_score=11.0,
            title="t",
            summary="s",
            remediation="r",
            source="NVD",
            reference_url="https://nvd.nist.gov/",
        )


def test_advisory_version_range_matching_and_severity_confidence_separation():
    rec = AdvisoryRecord(
        cve_id="CVE-2021-41773",
        product="apache_http_server",
        severity="Critical",
        cvss_score=7.5,
        title="Path Traversal Fixture",
        summary="Synthetic test advisory record.",
        remediation="Upgrade Apache HTTP Server.",
        source="Synthetic Test Fixture",
        reference_url="https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        affected_min_inclusive="2.4.49",
        affected_max_exclusive="2.4.50",
    )
    catalog = AdvisoryCatalog(records=(rec,))
    assert catalog.coverage_status == "local_catalog_active"

    assert len(catalog.match("apache_http_server", "2.4.49")) == 1
    assert len(catalog.match("apache_http_server", "2.4.50")) == 0
    assert len(catalog.match("apache_http_server", "ambiguous-ver")) == 0
    assert parse_version_tuple("2.4") == (2, 4, 0, 0)
    assert parse_version_tuple("not-a-version") is None

    scan = _make_scan(
        port_results=(
            PortResult(
                port=80,
                protocol="tcp",
                state="open",
                service="http",
                banner="HTTP/1.1 200 OK Server: Apache/2.4.49",
            ),
        )
    )
    analysis = AnalysisEngine(catalog=catalog).analyze_scan(scan)
    advisory_findings = [f for f in analysis.findings if f.category == "advisory_correlation"]
    assert len(advisory_findings) == 1
    af = advisory_findings[0]
    # Severity comes from advisory (Critical), but confidence is Low (banner only)
    assert af.severity == "Critical"
    assert af.confidence == "Low"
    assert af.verification_status == "potential_vulnerability"
    assert af.cve_id == "CVE-2021-41773"


# ---------------------------------------------------------------------------
# 5. Determinism, Deduplication & Partial Scan Coverage
# ---------------------------------------------------------------------------

def test_deterministic_analysis_and_partial_scan_note():
    scan = _make_scan(
        status="timed_out",
        port_results=(
            PortResult(port=80, protocol="tcp", state="open", service="http", banner="HTTP/1.1 200 OK"),
            PortResult(port=22, protocol="tcp", state="open", service="ssh", banner="SSH-2.0-OpenSSH_9.6"),
        ),
    )
    engine = AnalysisEngine()
    a1 = engine.analyze_scan(scan)
    a2 = engine.analyze_scan(scan)

    assert a1.analysis_id == a2.analysis_id
    assert [f.finding_id for f in a1.findings] == [f.finding_id for f in a2.findings]
    assert "partial coverage" in a1.risk_summary.lower()
    assert a1.advisory_coverage == "unavailable_no_local_feed"


# ---------------------------------------------------------------------------
# 6. Flask API Integration Tests
# ---------------------------------------------------------------------------

def test_flask_analyze_and_findings_endpoints():
    app = create_app("testing")
    client = app.test_client()

    # Spin up local loopback server
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            finally:
                conn.close()

    thr = threading.Thread(target=serve, daemon=True)
    thr.start()
    try:
        scan_res = client.post("/assessments/api/scans", json={"target": "127.0.0.1", "ports": str(port)})
        assert scan_res.status_code == 201
        scan_id = scan_res.get_json()["scan"]["scan_id"]

        # Before analysis, GET findings returns 404 ANALYSIS_NOT_FOUND
        pre = client.get(f"/assessments/api/scans/{scan_id}/findings")
        assert pre.status_code == 404
        assert pre.get_json()["error_code"] == "ANALYSIS_NOT_FOUND"

        # Analyze scan (user-supplied arbitrary payload must not inject findings)
        analyze_res = client.post(
            f"/assessments/api/scans/{scan_id}/analyze",
            json={"findings": [{"title": "Fake Critical"}]},
        )
        assert analyze_res.status_code == 200
        analysis = analyze_res.get_json()["analysis"]
        assert analysis["total_findings"] == 1
        finding_id = analysis["findings"][0]["finding_id"]
        assert analysis["findings"][0]["title"] == "SSH Administrative Service Accessible"

        # Retrieve findings and individual finding
        get_findings = client.get(f"/assessments/api/scans/{scan_id}/findings")
        assert get_findings.status_code == 200

        get_one = client.get(f"/assessments/api/scans/{scan_id}/findings/{finding_id}")
        assert get_one.status_code == 200
        assert get_one.get_json()["finding"]["finding_id"] == finding_id

        # Advisory status endpoint
        adv = client.get("/assessments/api/advisory-status")
        assert adv.status_code == 200
        assert adv.get_json()["advisory_coverage"] == "unavailable_no_local_feed"
    finally:
        stop.set()
        srv.close()
        thr.join(timeout=1.0)


def test_flask_analysis_error_handling_for_missing_and_invalid_ids():
    app = create_app("testing")
    client = app.test_client()

    assert client.post("/assessments/api/scans/bad-id/analyze").status_code == 404
    assert client.post("/assessments/api/scans/000000000000/analyze").status_code == 404
    assert client.get("/assessments/api/scans/000000000000/findings").status_code == 404
    assert client.get("/assessments/api/scans/000000000000/findings/000000000000").status_code == 404


# ---------------------------------------------------------------------------
# 7. Phase 4.1.1 Remediation Tests
# ---------------------------------------------------------------------------

def test_cross_protocol_fingerprinting_and_openssh_suffix():
    # SSH banner containing Apache must NOT extract Apache
    fp_ssh_spoof = extract_fingerprint("ssh", "SSH-2.0-Custom Apache/2.4.49")
    assert fp_ssh_spoof.product is None

    # HTTP banner containing OpenSSH must NOT extract OpenSSH
    fp_http_spoof = extract_fingerprint("http", "HTTP/1.1 200 OK Server: OpenSSH_8.9p1")
    assert fp_http_spoof.product is None

    # FTP banner extracts vsftpd; unknown service never guesses
    fp_ftp = extract_fingerprint("ftp", "220 (vsFTPd 3.0.3)")
    assert fp_ftp.product == "vsftpd"
    assert fp_ftp.version == "3.0.3"

    fp_unknown = extract_fingerprint("unknown", "OpenSSH_8.9p1 Apache/2.4.49")
    assert fp_unknown.product is None

    # OpenSSH portable suffix p1/p2 preserved, and does not falsely match numeric catalog ranges
    fp_openssh = extract_fingerprint("ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3")
    assert fp_openssh.product == "openssh"
    assert fp_openssh.version == "8.9p1"
    assert parse_version_tuple(fp_openssh.version) is None


def test_advisory_record_validation_and_four_part_versions():
    base_kwargs = {
        "cve_id": "CVE-2024-12345",
        "product": "nginx",
        "severity": "High",
        "title": "Test",
        "summary": "Summary",
        "remediation": "Upgrade",
        "source": "NVD",
        "reference_url": "https://nvd.nist.gov/",
    }

    with pytest.raises(ValueError, match="non-empty product"):
        AdvisoryRecord(**{**base_kwargs, "product": ""})

    with pytest.raises(ValueError, match="non-empty product"):
        AdvisoryRecord(**{**base_kwargs, "product": "   "})

    with pytest.raises(ValueError, match="affected_min_inclusive"):
        AdvisoryRecord(**{**base_kwargs, "affected_min_inclusive": "bad-ver"})

    with pytest.raises(ValueError, match="affected_max_exclusive"):
        AdvisoryRecord(**{**base_kwargs, "affected_max_exclusive": "1.2.bad"})

    with pytest.raises(ValueError, match="affected_versions"):
        AdvisoryRecord(**{**base_kwargs, "affected_versions": ("1.2.3", "invalid")})

    with pytest.raises(ValueError, match="strictly less"):
        AdvisoryRecord(**{**base_kwargs, "affected_min_inclusive": "2.0.0", "affected_max_exclusive": "2.0.0"})

    with pytest.raises(ValueError, match="strictly less"):
        AdvisoryRecord(**{**base_kwargs, "affected_min_inclusive": "2.1.0", "affected_max_exclusive": "2.0.0"})

    rec_4part = AdvisoryRecord(
        **{**base_kwargs, "affected_min_inclusive": "1.2.3.1", "affected_max_exclusive": "1.2.3.5"}
    )
    cat = AdvisoryCatalog(records=(rec_4part,))
    assert len(cat.match("nginx", "1.2.3.1")) == 1
    assert len(cat.match("nginx", "1.2.3.4")) == 1
    assert len(cat.match("nginx", "1.2.3.5")) == 0


def test_api_cross_scan_isolation_and_failed_scan_400():
    app = create_app("testing")
    scan_engine = app.extensions["scan_engine"]
    analyzer = app.extensions["analysis_engine"]

    scan_a = _make_scan(
        scan_id="aaaaaaaaaaaa",
        port_results=(PortResult(port=22, protocol="tcp", state="open", service="ssh", banner="SSH-2.0-OpenSSH_9.6"),),
    )
    scan_b = _make_scan(
        scan_id="bbbbbbbbbbbb",
        port_results=(PortResult(port=80, protocol="tcp", state="open", service="http", banner="HTTP/1.1 200 OK"),),
    )
    scan_failed = _make_scan(scan_id="cccccccccccc", status="failed")

    scan_engine._store_result(scan_a)
    scan_engine._store_result(scan_b)
    scan_engine._store_result(scan_failed)

    analysis_a = analyzer.analyze_scan(scan_a)
    analyzer.analyze_scan(scan_b)
    finding_from_a = analysis_a.findings[0].finding_id

    client = app.test_client()
    # Cross-scan finding retrieval must return 404
    cross_res = client.get(f"/assessments/api/scans/bbbbbbbbbbbb/findings/{finding_from_a}")
    assert cross_res.status_code == 404

    # Analyzing a failed scan must return 400 SCAN_INCOMPLETE
    failed_res = client.post("/assessments/api/scans/cccccccccccc/analyze")
    assert failed_res.status_code == 400
    assert failed_res.get_json()["error_code"] == "SCAN_INCOMPLETE"


def test_analysis_engine_bounded_history_and_concurrency():
    engine = AnalysisEngine(max_history=2)
    s1 = _make_scan(scan_id="111111111111")
    s2 = _make_scan(scan_id="222222222222")
    s3 = _make_scan(scan_id="333333333333")

    engine.analyze_scan(s1)
    engine.analyze_scan(s2)
    engine.analyze_scan(s3)

    assert engine.get_analysis("111111111111") is None
    assert engine.get_analysis("222222222222") is not None
    assert engine.get_analysis("333333333333") is not None

    # Concurrent synchronized analysis calls remain deterministic and thread-safe
    barrier = threading.Barrier(4)
    results = []
    lock = threading.Lock()
    scan_shared = _make_scan(
        scan_id="444444444444",
        port_results=(PortResult(port=80, protocol="tcp", state="open", service="http", banner="HTTP/1.1 200 OK"),),
    )

    def worker():
        barrier.wait(timeout=2.0)
        res = engine.analyze_scan(scan_shared)
        with lock:
            results.append(res)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=2.0)

    assert len(results) == 4
    assert len({r.analysis_id for r in results}) == 1
    assert len({r.findings[0].finding_id for r in results}) == 1
