"""Main application routes: Command Center, Health Check, and System Configuration."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for

from app.analyzer.models import SEVERITIES
from app.demo import get_active_stores
from app.routes.assessments import _is_same_origin

main_bp = Blueprint("main", __name__)


def _safe_next_path(raw_next: str | None) -> str:
    if not raw_next:
        return url_for("main.command_center")
    candidate = raw_next.strip()
    if candidate.startswith("/") and not candidate.startswith("//"):
        return candidate
    return url_for("main.command_center")


@main_bp.post("/mode")
def set_mode():
    """Toggle session data context between Live Mode and read-only Demo Mode."""
    expected_host = request.host
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    if origin is not None and not _is_same_origin(origin, expected_host):
        return jsonify({"status": "error", "error_code": "CROSS_ORIGIN_FORBIDDEN"}), 403
    if origin is None and referer is not None and not _is_same_origin(referer, expected_host):
        return jsonify({"status": "error", "error_code": "CROSS_ORIGIN_FORBIDDEN"}), 403

    requested_mode = (request.form.get("mode") or "").strip().lower()
    if requested_mode in {"demo", "live"}:
        session["demo_mode"] = requested_mode == "demo"
    return redirect(_safe_next_path(request.form.get("next")))


@main_bp.get("/")
def command_center():
    """Render the NEXSHIELD Command Center with active Live or Demo scan summaries."""
    scan_engine, analysis_engine = get_active_stores()

    scans = scan_engine.list_scans()
    severity_totals = {sev: 0 for sev in SEVERITIES}
    analyzed_count = 0
    recent_assessments = []
    priority_findings = []

    for scan in scans:
        analysis = analysis_engine.get_analysis(scan.scan_id)
        if analysis is not None:
            analyzed_count += 1
            for sev in SEVERITIES:
                severity_totals[sev] += analysis.severity_counts.get(sev, 0)
            for finding in analysis.findings:
                if finding.severity in {"Critical", "High", "Medium"}:
                    priority_findings.append(finding)

        if len(recent_assessments) < 5:
            recent_assessments.append({"scan": scan, "analysis": analysis})

    priority_findings = priority_findings[:6]

    return render_template(
        "main/command_center.html",
        active_nav="command_center",
        total_scans=len(scans),
        analyzed_count=analyzed_count,
        severity_totals=severity_totals,
        recent_assessments=recent_assessments,
        priority_findings=priority_findings,
        advisory_coverage=analysis_engine.catalog.coverage_status,
        advisory_count=analysis_engine.catalog.record_count,
        max_history=current_app.config["SCAN_MAX_HISTORY"],
    )


@main_bp.get("/health")
def health():
    """Return minimal application health status without exposing sensitive configuration."""
    return jsonify(
        {
            "status": "ok",
            "service": current_app.config["APP_NAME"],
            "short_name": current_app.config["APP_SHORT_NAME"],
            "version": current_app.config["APP_VERSION"],
        }
    ), 200


@main_bp.get("/configuration")
def configuration():
    """Render safe, non-sensitive system configuration defaults and policy."""
    analysis_engine = current_app.extensions["analysis_engine"]
    safe_settings = {
        "app_name": current_app.config["APP_NAME"],
        "app_version": current_app.config["APP_VERSION"],
        "max_request_bytes": current_app.config["MAX_CONTENT_LENGTH"],
        "default_timeout_seconds": current_app.config["SCAN_DEFAULT_TIMEOUT"],
        "max_timeout_seconds": current_app.config["SCAN_MAX_TIMEOUT"],
        "max_concurrency": current_app.config["SCAN_MAX_CONCURRENCY"],
        "max_ports": current_app.config["SCAN_MAX_PORTS"],
        "max_active_scans": current_app.config["SCAN_MAX_ACTIVE_SCANS"],
        "max_duration_seconds": current_app.config["SCAN_MAX_DURATION_SECONDS"],
        "max_banner_bytes": current_app.config["SCAN_MAX_BANNER_BYTES"],
        "max_history": current_app.config["SCAN_MAX_HISTORY"],
        "log_level": current_app.config["LOG_LEVEL"],
        "allowed_cidrs": current_app.config["SCAN_ALLOWED_CIDRS"],
        "allowed_hostnames": current_app.config["SCAN_ALLOWED_HOSTNAMES"],
        "allow_private_dns": current_app.config["SCAN_ALLOW_PRIVATE_DNS"],
        "advisory_coverage": analysis_engine.catalog.coverage_status,
        "advisory_record_count": analysis_engine.catalog.record_count,
    }
    return render_template(
        "main/configuration.html",
        active_nav="configuration",
        safe_settings=safe_settings,
    )
