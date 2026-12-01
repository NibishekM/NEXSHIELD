"""Assessment workflow routes and controlled scanner API endpoints."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from flask import Blueprint, current_app, jsonify, render_template, request

from app.analyzer import AnalysisEngine
from app.demo import get_active_stores, is_demo_mode
from app.scanner import DuplicateScanError, ScanCapacityError, ScanEngine

assessments_bp = Blueprint("assessments", __name__, url_prefix="/assessments")

_SCAN_ID_RE = re.compile(r"^[a-f0-9]{12}$")


def _get_engine() -> ScanEngine:
    return get_active_stores()[0]


def _get_analyzer() -> AnalysisEngine:
    return get_active_stores()[1]


def _demo_readonly_response():
    return (
        jsonify(
            {
                "status": "error",
                "error_code": "DEMO_MODE_READ_ONLY",
                "message": "Demo Mode is read-only. Switch to Live Mode to validate targets, run scans, or trigger live analysis.",
            }
        ),
        403,
    )


def _is_same_origin(url_value: str, expected_host: str) -> bool:
    """Return True if url_value is a valid http(s) URL matching expected_host."""
    if not url_value or url_value.strip().lower() == "null":
        return False
    parsed = urlparse(url_value)
    return parsed.scheme in {"http", "https"} and parsed.netloc.lower() == expected_host.lower()


@assessments_bp.before_request
def _protect_api_post_requests():
    """Enforce same-origin checks (when Origin/Referer present) and JSON content type on POST APIs."""
    if request.method != "POST" or not request.path.startswith("/assessments/api/"):
        return None

    expected_host = request.host
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")

    if origin is not None:
        if not _is_same_origin(origin, expected_host):
            return (
                jsonify(
                    {
                        "status": "error",
                        "error_code": "CROSS_ORIGIN_FORBIDDEN",
                        "message": "Cross-origin requests are not permitted.",
                    }
                ),
                403,
            )
    elif referer is not None:
        if not _is_same_origin(referer, expected_host):
            return (
                jsonify(
                    {
                        "status": "error",
                        "error_code": "CROSS_ORIGIN_FORBIDDEN",
                        "message": "Cross-origin requests are not permitted.",
                    }
                ),
                403,
            )

    if not request.is_json:
        # Allow bodyless POST on .../analyze when no Content-Type is sent (e.g. non-browser clients),
        # while strictly rejecting form/text Content-Types and any body without application/json.
        if request.path.endswith("/analyze") and not request.content_type and not request.get_data():
            return None
        return (
            jsonify(
                {
                    "status": "error",
                    "error_code": "INVALID_CONTENT_TYPE",
                    "message": "Content-Type must be application/json.",
                }
            ),
            400,
        )

    return None


@assessments_bp.get("/new")
def new_assessment():
    """Render the New Assessment target submission view."""
    return render_template(
        "assessments/new.html",
        active_nav="new_assessment",
        max_ports=current_app.config["SCAN_MAX_PORTS"],
        default_ports=",".join(str(p) for p in current_app.config["SCAN_COMMON_PORTS"]),
    )


@assessments_bp.get("/live")
def live_scan():
    """Render the Live Scan view for a requested or latest scan."""
    scan_id = request.args.get("scan_id", "").strip()
    engine = _get_engine()
    analyzer = _get_analyzer()

    scans = engine.list_scans()
    selected_scan = None
    scan_missing = False

    if scan_id:
        if _SCAN_ID_RE.match(scan_id):
            selected_scan = engine.get_scan(scan_id)
        if selected_scan is None:
            scan_missing = True
    elif scans:
        selected_scan = scans[0]

    analysis = analyzer.get_analysis(selected_scan.scan_id) if selected_scan else None
    return render_template(
        "assessments/live.html",
        active_nav="live_scan",
        scan=selected_scan,
        analysis=analysis,
        scan_missing=scan_missing,
        requested_scan_id=scan_id,
    )


@assessments_bp.get("/ports")
def port_intelligence():
    """Render Port Intelligence across stored scans or a specific scan_id."""
    scan_id = request.args.get("scan_id", "").strip()
    engine = _get_engine()
    scans = engine.list_scans()

    port_rows = []
    if scan_id and _SCAN_ID_RE.match(scan_id):
        target_scan = engine.get_scan(scan_id)
        target_scans = [target_scan] if target_scan else []
    else:
        target_scans = scans

    for scan in target_scans:
        for pr in scan.port_results:
            port_rows.append({"scan": scan, "port": pr})

    return render_template(
        "assessments/ports.html",
        active_nav="port_intelligence",
        port_rows=port_rows,
        scans=scans,
        selected_scan_id=scan_id,
    )


@assessments_bp.get("/exposures")
def exposure_registry():
    """Render the Exposure Registry populated from real Phase 4 analysis results."""
    scan_id = request.args.get("scan_id", "").strip()
    engine = _get_engine()
    analyzer = _get_analyzer()
    scans = engine.list_scans()

    if scan_id and _SCAN_ID_RE.match(scan_id):
        target_scan = engine.get_scan(scan_id)
        target_scans = [target_scan] if target_scan else []
    else:
        target_scans = scans

    findings = []
    unanalyzed_scans = []
    for scan in target_scans:
        analysis = analyzer.get_analysis(scan.scan_id)
        if analysis is None:
            if scan.status != "failed":
                unanalyzed_scans.append(scan)
        else:
            findings.extend(analysis.findings)

    return render_template(
        "assessments/exposures.html",
        active_nav="exposure_registry",
        findings=findings,
        scans=scans,
        unanalyzed_scans=unanalyzed_scans,
        selected_scan_id=scan_id,
    )


@assessments_bp.get("/archive")
def assessment_archive():
    """Render the Assessment Archive showing bounded in-memory scan history."""
    engine = _get_engine()
    analyzer = _get_analyzer()
    scans = engine.list_scans()

    records = [
        {"scan": scan, "analysis": analyzer.get_analysis(scan.scan_id)}
        for scan in scans
    ]
    return render_template(
        "assessments/archive.html",
        active_nav="assessment_archive",
        records=records,
        max_history=current_app.config["SCAN_MAX_HISTORY"],
    )


@assessments_bp.post("/api/validate-target")
def api_validate_target():
    """Validate a scan target against the restrictive authorization policy."""
    if is_demo_mode():
        return _demo_readonly_response()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return (
            jsonify({"status": "error", "error_code": "INVALID_JSON", "message": "JSON object required."}),
            400,
        )

    raw_target = payload.get("target")
    result = _get_engine().validate_target_only(raw_target)
    status_code = 200 if result.valid else 400
    return jsonify({"status": "ok" if result.valid else "error", **result.to_dict()}), status_code


@assessments_bp.post("/api/scans")
def api_create_scan():
    """Validate and execute a synchronous, bounded TCP port scan."""
    if is_demo_mode():
        return _demo_readonly_response()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return (
            jsonify({"status": "error", "error_code": "INVALID_JSON", "message": "JSON object required."}),
            400,
        )

    raw_target = payload.get("target")
    raw_ports = payload.get("ports")
    identify_services = payload.get("identify_services", True)
    if not isinstance(identify_services, bool):
        return (
            jsonify(
                {
                    "status": "error",
                    "error_code": "INVALID_PARAMETER",
                    "message": "'identify_services' must be a boolean.",
                }
            ),
            400,
        )

    engine = _get_engine()
    try:
        scan_result, err_code, err_msg = engine.execute_scan(
            raw_target,
            raw_ports,
            identify_services=identify_services,
        )
    except ScanCapacityError as exc:
        return (
            jsonify({"status": "error", "error_code": "SCAN_CAPACITY_EXCEEDED", "message": str(exc)}),
            429,
        )
    except DuplicateScanError as exc:
        return (
            jsonify({"status": "error", "error_code": "DUPLICATE_SCAN", "message": str(exc)}),
            409,
        )

    if scan_result is None:
        return (
            jsonify({"status": "error", "error_code": err_code, "message": err_msg}),
            400,
        )

    return jsonify({"status": "ok", "persistent": False, "scan": scan_result.to_dict()}), 201


@assessments_bp.get("/api/scans")
def api_list_scans():
    """List recent in-memory scans (not persistent across restarts)."""
    scans = [scan.to_dict() for scan in _get_engine().list_scans()]
    return jsonify({"status": "ok", "persistent": False, "scans": scans}), 200


@assessments_bp.get("/api/scans/<scan_id>")
def api_get_scan(scan_id: str):
    """Retrieve a specific in-memory scan result by ID."""
    if not _SCAN_ID_RE.match(scan_id):
        return (
            jsonify({"status": "error", "error_code": "SCAN_NOT_FOUND", "message": "Scan not found."}),
            404,
        )

    scan = _get_engine().get_scan(scan_id)
    if scan is None:
        return (
            jsonify({"status": "error", "error_code": "SCAN_NOT_FOUND", "message": "Scan not found."}),
            404,
        )

    return jsonify({"status": "ok", "persistent": False, "scan": scan.to_dict()}), 200


@assessments_bp.post("/api/scans/<scan_id>/analyze")
def api_analyze_scan(scan_id: str):
    """Analyze an existing in-memory ScanResult and return structured findings."""
    if is_demo_mode():
        return _demo_readonly_response()
    if request.get_data() and request.get_json(silent=True) is None:
        return (
            jsonify({"status": "error", "error_code": "INVALID_JSON", "message": "Malformed JSON body."}),
            400,
        )

    if not _SCAN_ID_RE.match(scan_id):
        return (
            jsonify({"status": "error", "error_code": "SCAN_NOT_FOUND", "message": "Scan not found."}),
            404,
        )

    scan = _get_engine().get_scan(scan_id)
    if scan is None:
        return (
            jsonify({"status": "error", "error_code": "SCAN_NOT_FOUND", "message": "Scan not found."}),
            404,
        )

    if scan.status == "failed":
        return (
            jsonify(
                {
                    "status": "error",
                    "error_code": "SCAN_INCOMPLETE",
                    "message": "Cannot analyze a failed scan.",
                }
            ),
            400,
        )

    analysis = _get_analyzer().analyze_scan(scan)
    return jsonify({"status": "ok", "persistent": False, "analysis": analysis.to_dict()}), 200


@assessments_bp.get("/api/scans/<scan_id>/findings")
def api_get_scan_findings(scan_id: str):
    """Retrieve stored analysis and findings for a specific scan."""
    if not _SCAN_ID_RE.match(scan_id):
        return (
            jsonify({"status": "error", "error_code": "SCAN_NOT_FOUND", "message": "Scan not found."}),
            404,
        )

    if _get_engine().get_scan(scan_id) is None:
        return (
            jsonify({"status": "error", "error_code": "SCAN_NOT_FOUND", "message": "Scan not found."}),
            404,
        )

    analysis = _get_analyzer().get_analysis(scan_id)
    if analysis is None:
        return (
            jsonify(
                {
                    "status": "error",
                    "error_code": "ANALYSIS_NOT_FOUND",
                    "message": "Scan has not been analyzed yet.",
                }
            ),
            404,
        )

    return jsonify({"status": "ok", "persistent": False, "analysis": analysis.to_dict()}), 200


@assessments_bp.get("/api/scans/<scan_id>/findings/<finding_id>")
def api_get_single_finding(scan_id: str, finding_id: str):
    """Retrieve a single finding from a stored scan analysis."""
    if not _SCAN_ID_RE.match(scan_id) or not _SCAN_ID_RE.match(finding_id):
        return (
            jsonify({"status": "error", "error_code": "FINDING_NOT_FOUND", "message": "Finding not found."}),
            404,
        )

    finding = _get_analyzer().get_finding(scan_id, finding_id)
    if finding is None:
        return (
            jsonify({"status": "error", "error_code": "FINDING_NOT_FOUND", "message": "Finding not found."}),
            404,
        )

    return jsonify({"status": "ok", "persistent": False, "finding": finding.to_dict()}), 200


@assessments_bp.get("/api/advisory-status")
def api_advisory_status():
    """Report local advisory catalog coverage without fabricating records."""
    catalog = _get_analyzer().catalog
    return (
        jsonify(
            {
                "status": "ok",
                "advisory_coverage": catalog.coverage_status,
                "record_count": catalog.record_count,
            }
        ),
        200,
    )
