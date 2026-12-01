"""Phase 5 UI and backend integration tests for NEXSHIELD."""

from __future__ import annotations

import socket
import threading

from app import create_app
from app.scanner.models import PortResult, ScanResult


def test_all_eight_screens_render_empty_states():
    app = create_app("testing")
    client = app.test_client()

    routes_and_markers = [
        ("/", "No assessments have been performed yet."),
        ("/assessments/new", "Assessment Configuration"),
        ("/assessments/live", "No scan has been executed in this session."),
        ("/assessments/ports", "No port results recorded yet."),
        ("/assessments/exposures", "No analyzed findings recorded yet."),
        ("/assessments/archive", "No archived assessments found."),
        ("/reports/", "No assessment data available to report."),
        ("/configuration", "Operational Policy &amp; Limits"),
    ]
    for path, expected in routes_and_markers:
        res = client.get(path)
        assert res.status_code == 200, f"Failed on {path}"
        body = res.get_data(as_text=True)
        assert expected in body, f"Missing expected marker {expected!r} on {path}"
        assert app.config["SECRET_KEY"] not in body

    cc_empty = client.get("/").get_data(as_text=True)
    assert "0 RECORDS" in cc_empty


def test_full_ui_flow_with_real_scan_analysis_and_json_export():
    app = create_app("testing")
    client = app.test_client()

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

        analyze_res = client.post(f"/assessments/api/scans/{scan_id}/analyze")
        assert analyze_res.status_code == 200

        # Command Center reflects real scan
        cc = client.get("/").get_data(as_text=True)
        assert scan_id in cc
        assert "127.0.0.1" in cc

        # Live Scan shows real port
        live = client.get(f"/assessments/live?scan_id={scan_id}").get_data(as_text=True)
        assert f"{port}/tcp" in live
        assert "OpenSSH_9.6" in live

        # Port Intelligence shows real port
        ports = client.get(f"/assessments/ports?scan_id={scan_id}").get_data(as_text=True)
        assert f"{port}/tcp" in ports
        assert "ssh" in ports

        # Exposure Registry shows real finding & verification status
        exposures = client.get(f"/assessments/exposures?scan_id={scan_id}").get_data(as_text=True)
        assert "SSH Administrative Service Accessible" in exposures
        assert "SECURITY_OBSERVATION" in exposures

        # Archive shows stored scan with singular finding grammar
        archive = client.get("/assessments/archive").get_data(as_text=True)
        assert scan_id in archive
        assert "1 FINDING" in archive
        assert "1 FINDINGS" not in archive

        # Reports view and JSON export
        report_html = client.get(f"/reports/?scan_id={scan_id}").get_data(as_text=True)
        assert "Export JSON" in report_html
        assert "unavailable_no_local_feed" in report_html

        export_res = client.get(f"/reports/export/{scan_id}.json")
        assert export_res.status_code == 200
        assert "attachment;" in export_res.headers.get("Content-Disposition", "")
        exported = export_res.get_json()
        assert exported["scan"]["scan_id"] == scan_id
        assert exported["analysis"]["total_findings"] == 1
    finally:
        stop.set()
        srv.close()
        thr.join(timeout=1.0)


def test_partial_scan_warnings_and_missing_scan_ui_handling():
    app = create_app("testing")
    scan_engine = app.extensions["scan_engine"]
    partial_scan = ScanResult(
        scan_id="deadbeef1234",
        target="127.0.0.1",
        validated_addresses=("127.0.0.1",),
        scanned_address="127.0.0.1",
        status="timed_out",
        started_at="2026-11-29T12:00:00+00:00",
        completed_at="2026-11-29T12:00:30+00:00",
        duration_ms=30000.0,
        requested_ports=(80, 443),
        total_ports_checked=1,
        open_count=0,
        closed_count=1,
        filtered_or_unreachable_count=0,
        error_count=0,
        port_results=(PortResult(port=80, protocol="tcp", state="closed"),),
        error_summary="Scan reached maximum allowed duration; partial results preserved.",
    )
    scan_engine._store_result(partial_scan)

    client = app.test_client()
    live_body = client.get("/assessments/live?scan_id=deadbeef1234").get_data(as_text=True)
    assert "Partial Scan Coverage" in live_body

    report_body = client.get("/reports/?scan_id=deadbeef1234").get_data(as_text=True)
    assert "Incomplete Scan Coverage" in report_body

    missing_live = client.get("/assessments/live?scan_id=000000000000")
    assert missing_live.status_code == 200
    assert "was not found in session memory" in missing_live.get_data(as_text=True)

    assert client.get("/reports/export/000000000000.json").status_code == 404


def test_archive_finding_pluralization_for_zero_and_multiple_findings():
    app = create_app("testing")
    scan_engine = app.extensions["scan_engine"]
    analyzer = app.extensions["analysis_engine"]

    scan_zero = ScanResult(
        scan_id="aaaa1111bbbb",
        target="127.0.0.1",
        validated_addresses=("127.0.0.1",),
        scanned_address="127.0.0.1",
        status="completed",
        started_at="2026-11-29T12:00:00+00:00",
        completed_at="2026-11-29T12:00:01+00:00",
        duration_ms=10.0,
        requested_ports=(80,),
        total_ports_checked=1,
        open_count=0,
        closed_count=1,
        filtered_or_unreachable_count=0,
        error_count=0,
        port_results=(PortResult(port=80, protocol="tcp", state="closed"),),
    )
    scan_two = ScanResult(
        scan_id="cccc2222dddd",
        target="127.0.0.1",
        validated_addresses=("127.0.0.1",),
        scanned_address="127.0.0.1",
        status="completed",
        started_at="2026-11-29T12:00:00+00:00",
        completed_at="2026-11-29T12:00:01+00:00",
        duration_ms=10.0,
        requested_ports=(22, 80),
        total_ports_checked=2,
        open_count=2,
        closed_count=0,
        filtered_or_unreachable_count=0,
        error_count=0,
        port_results=(
            PortResult(port=22, protocol="tcp", state="open", service="ssh", banner="SSH-2.0-OpenSSH_9.6"),
            PortResult(port=80, protocol="tcp", state="open", service="http", banner="HTTP/1.1 200 OK"),
        ),
    )
    scan_engine._store_result(scan_zero)
    scan_engine._store_result(scan_two)
    analyzer.analyze_scan(scan_zero)
    analyzer.analyze_scan(scan_two)

    archive_body = app.test_client().get("/assessments/archive").get_data(as_text=True)
    assert "0 FINDINGS" in archive_body
    assert "2 FINDINGS" in archive_body


def test_demo_mode_toggle_unified_screens_and_readonly_api():
    app = create_app("testing")
    client = app.test_client()

    # Default is Live Mode (empty)
    cc_live = client.get("/").get_data(as_text=True)
    assert "No assessments have been performed yet." in cc_live
    assert "DEMO DATA" not in cc_live

    # Switch to Demo Mode via POST /mode
    toggle_res = client.post("/mode", data={"mode": "demo", "next": "/"}, follow_redirects=True)
    assert toggle_res.status_code == 200
    cc_demo = toggle_res.get_data(as_text=True)
    assert "DEMO DATA" in cc_demo
    assert "192.168.56.10" in cc_demo

    # All 8 screens render cleanly in Demo Mode using the same templates
    for path in (
        "/",
        "/assessments/new",
        "/assessments/live",
        "/assessments/ports",
        "/assessments/exposures",
        "/assessments/archive",
        "/reports/",
        "/configuration",
    ):
        res = client.get(path)
        assert res.status_code == 200, f"Demo Mode failed on {path}"
        assert "DEMO DATA" in res.get_data(as_text=True)

    # Read-only enforcement on POST APIs while in Demo Mode
    for endpoint, payload in (
        ("/assessments/api/validate-target", {"target": "127.0.0.1"}),
        ("/assessments/api/scans", {"target": "127.0.0.1", "ports": "80"}),
        ("/assessments/api/scans/d00000000001/analyze", {}),
    ):
        api_res = client.post(endpoint, json=payload)
        assert api_res.status_code == 403
        assert api_res.get_json()["error_code"] == "DEMO_MODE_READ_ONLY"

    # Demo JSON export succeeds and marks illustrative sample
    exp_res = client.get("/reports/export/d00000000001.json")
    assert exp_res.status_code == 200
    exp_json = exp_res.get_json()
    assert exp_json["demo_mode"] is True
    assert exp_json["illustrative_sample"] is True
    assert exp_json["scan"]["scan_id"] == "d00000000001"

    # Switch back to Live Mode -> demo data does not leak into Live Mode
    live_res = client.post("/mode", data={"mode": "live", "next": "/"}, follow_redirects=True)
    assert live_res.status_code == 200
    live_body = live_res.get_data(as_text=True)
    assert "No assessments have been performed yet." in live_body
    assert "d00000000001" not in live_body
