"""Intelligence Reports routes using real stored scan and analysis data."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from flask import Blueprint, Response, current_app, jsonify, render_template, request

from app.demo import get_active_stores, is_demo_mode

reports_bp = Blueprint("reports", __name__, url_prefix="/reports")

_SCAN_ID_RE = re.compile(r"^[a-f0-9]{12}$")


@reports_bp.get("/")
def index():
    """Render the Intelligence Reports view for a selected or latest stored scan."""
    scan_id = request.args.get("scan_id", "").strip()
    scan_engine, analysis_engine = get_active_stores()

    scans = scan_engine.list_scans()
    selected_scan = None
    scan_missing = False

    if scan_id:
        if _SCAN_ID_RE.match(scan_id):
            selected_scan = scan_engine.get_scan(scan_id)
        if selected_scan is None:
            scan_missing = True
    elif scans:
        selected_scan = scans[0]

    analysis = analysis_engine.get_analysis(selected_scan.scan_id) if selected_scan else None

    return render_template(
        "reports/index.html",
        active_nav="reports",
        scans=scans,
        scan=selected_scan,
        analysis=analysis,
        scan_missing=scan_missing,
        requested_scan_id=scan_id,
        advisory_coverage=analysis_engine.catalog.coverage_status,
        advisory_count=analysis_engine.catalog.record_count,
    )


@reports_bp.get("/export/<scan_id>.json")
def export_json(scan_id: str):
    """Export a structured JSON assessment report for an existing stored scan."""
    if not _SCAN_ID_RE.match(scan_id):
        return jsonify({"status": "error", "error_code": "SCAN_NOT_FOUND", "message": "Scan not found."}), 404

    scan_engine, analysis_engine = get_active_stores()

    scan = scan_engine.get_scan(scan_id)
    if scan is None:
        return jsonify({"status": "error", "error_code": "SCAN_NOT_FOUND", "message": "Scan not found."}), 404

    analysis = analysis_engine.get_analysis(scan_id)
    demo = is_demo_mode()
    report_payload = {
        "product": current_app.config["APP_NAME"],
        "version": current_app.config["APP_VERSION"],
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "demo_mode": demo,
        "illustrative_sample": demo,
        "persistent_storage": False,
        "advisory_coverage": analysis_engine.catalog.coverage_status,
        "scan": scan.to_dict(),
        "analysis": analysis.to_dict() if analysis is not None else None,
    }

    return Response(
        json.dumps(report_payload, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="nexshield-report-{scan_id}.json"'},
    )
