"""Phase 6.1 security hardening tests: HTTP headers, CSP, HSTS, CSRF/Origin, and 413 handling."""

from __future__ import annotations

import pytest

from app import create_app
from app.scanner.models import PortResult, ScanResult


def _seed_completed_scan(app, scan_id: str = "a1b2c3d4e5f6") -> None:
    scan = ScanResult(
        scan_id=scan_id,
        target="127.0.0.1",
        validated_addresses=("127.0.0.1",),
        scanned_address="127.0.0.1",
        status="completed",
        started_at="2026-11-29T12:00:00+00:00",
        completed_at="2026-11-29T12:00:01+00:00",
        duration_ms=12.0,
        requested_ports=(80,),
        total_ports_checked=1,
        open_count=1,
        closed_count=0,
        filtered_or_unreachable_count=0,
        error_count=0,
        port_results=(PortResult(port=80, protocol="tcp", state="open", service="http", banner="HTTP/1.1 200 OK"),),
    )
    app.extensions["scan_engine"]._store_result(scan)


@pytest.mark.parametrize("path", ["/", "/health", "/assessments/api/advisory-status", "/nonexistent-route"])
def test_security_headers_present_on_all_responses(path):
    app = create_app("testing")
    client = app.test_client()
    res = client.get(path)

    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"

    csp = res.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "'unsafe-eval'" not in csp
    assert "Strict-Transport-Security" not in res.headers


def test_hsts_only_sent_in_https_production(monkeypatch):
    monkeypatch.setenv("NEXSHIELD_SECRET_KEY", "test-production-secret-key-for-hsts")
    app = create_app("production")
    client = app.test_client()

    http_res = client.get("/health", base_url="http://localhost")
    assert "Strict-Transport-Security" not in http_res.headers

    https_res = client.get("/health", base_url="https://localhost")
    assert "max-age=31536000" in https_res.headers.get("Strict-Transport-Security", "")


def test_csrf_origin_and_referer_and_content_type_protection():
    app = create_app("testing")
    _seed_completed_scan(app, "a1b2c3d4e5f6")
    client = app.test_client()
    analyzer = app.extensions["analysis_engine"]

    # 1. Cross-origin Origin header rejected on analyze, and analysis is NOT triggered
    cross_res = client.post(
        "/assessments/api/scans/a1b2c3d4e5f6/analyze",
        json={},
        headers={"Origin": "https://evil.example"},
    )
    assert cross_res.status_code == 403
    assert cross_res.get_json()["error_code"] == "CROSS_ORIGIN_FORBIDDEN"
    assert analyzer.get_analysis("a1b2c3d4e5f6") is None

    # 2. Null Origin rejected
    null_res = client.post(
        "/assessments/api/scans/a1b2c3d4e5f6/analyze",
        json={},
        headers={"Origin": "null"},
    )
    assert null_res.status_code == 403

    # 3. Mismatched Referer fallback rejected
    ref_bad = client.post(
        "/assessments/api/validate-target",
        json={"target": "127.0.0.1"},
        headers={"Referer": "https://evil.example/attack.html"},
    )
    assert ref_bad.status_code == 403

    # 4. HTML form Content-Type rejected on analyze (does not trigger analysis)
    form_res = client.post(
        "/assessments/api/scans/a1b2c3d4e5f6/analyze",
        data={"fake": "1"},
        content_type="application/x-www-form-urlencoded",
    )
    assert form_res.status_code == 400
    assert form_res.get_json()["error_code"] == "INVALID_CONTENT_TYPE"
    assert analyzer.get_analysis("a1b2c3d4e5f6") is None

    # 5. Malformed JSON on analyze rejected
    bad_json = client.post(
        "/assessments/api/scans/a1b2c3d4e5f6/analyze",
        data="{not-valid-json",
        content_type="application/json",
    )
    assert bad_json.status_code == 400
    assert bad_json.get_json()["error_code"] == "INVALID_JSON"
    assert analyzer.get_analysis("a1b2c3d4e5f6") is None

    # 6. Same-origin Origin + JSON succeeds
    ok_res = client.post(
        "/assessments/api/scans/a1b2c3d4e5f6/analyze",
        json={},
        headers={"Origin": "http://localhost"},
    )
    assert ok_res.status_code == 200
    assert analyzer.get_analysis("a1b2c3d4e5f6") is not None

    # 7. Same-origin Referer fallback succeeds on validate-target
    ok_ref = client.post(
        "/assessments/api/validate-target",
        json={"target": "127.0.0.1"},
        headers={"Referer": "http://localhost/assessments/new"},
    )
    assert ok_ref.status_code == 200


def test_custom_413_handler_json_and_html():
    app = create_app("testing")
    assert app.config["MAX_CONTENT_LENGTH"] == 1024 * 1024

    @app.post("/_test_upload_html")
    def _test_upload_html():
        from flask import request
        _ = request.form
        return "ok", 200

    client = app.test_client()
    oversized = "x" * (1024 * 1024 + 128)

    api_res = client.post(
        "/assessments/api/scans",
        data=oversized,
        content_type="application/json",
    )
    assert api_res.status_code == 413
    payload = api_res.get_json()
    assert payload["code"] == 413
    assert payload["error_code"] == "PAYLOAD_TOO_LARGE"

    html_res = client.post(
        "/_test_upload_html",
        data=oversized,
        content_type="application/x-www-form-urlencoded",
    )
    assert html_res.status_code == 413
    assert "HTTP 413 // PAYLOAD TOO LARGE" in html_res.get_data(as_text=True)
