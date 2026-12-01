"""NEXSHIELD Flask application factory."""

from __future__ import annotations

import logging
from typing import Any

from flask import Flask, jsonify, render_template, request

from app.analyzer import AnalysisEngine
from app.demo import is_demo_mode
from app.scanner import ScanEngine, TargetPolicy
from config import get_config


def _configure_logging(app: Flask) -> None:
    """Configure structured application logging."""
    level_name = app.config.get("LOG_LEVEL", "INFO")
    level = getattr(logging, level_name, logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    root_logger = logging.getLogger("nexshield")
    root_logger.setLevel(level)
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)

    app.logger.handlers = root_logger.handlers
    app.logger.setLevel(level)


_CSP_POLICY = "; ".join(
    [
        "default-src 'self'",
        "base-uri 'self'",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "img-src 'self' data:",
        "connect-src 'self'",
    ]
)


def _register_security_headers(app: Flask) -> None:
    """Attach baseline HTTP security headers to every response."""

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Content-Security-Policy", _CSP_POLICY)
        if not app.debug and not app.testing and request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


def _register_error_handlers(app: Flask) -> None:
    """Register user-friendly 404, 413, and 500 error handlers without leaking traces."""

    @app.errorhandler(404)
    def handle_not_found(error: Any):
        app.logger.warning("404 Not Found: path=%s", request.path)
        if request.accept_mimetypes.best == "application/json":
            return jsonify({"status": "error", "code": 404, "message": "Resource not found."}), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def handle_payload_too_large(error: Any):
        app.logger.warning("413 Payload Too Large: path=%s", request.path)
        if (
            request.path.startswith("/assessments/api/")
            or request.is_json
            or request.accept_mimetypes.best == "application/json"
        ):
            return (
                jsonify(
                    {
                        "status": "error",
                        "code": 413,
                        "error_code": "PAYLOAD_TOO_LARGE",
                        "message": "Request payload exceeds the maximum allowed size.",
                    }
                ),
                413,
            )
        return render_template("errors/413.html"), 413

    @app.errorhandler(500)
    def handle_internal_error(error: Any):
        app.logger.error("500 Internal Server Error: path=%s", request.path)
        if request.accept_mimetypes.best == "application/json":
            return (
                jsonify({"status": "error", "code": 500, "message": "An internal error occurred."}),
                500,
            )
        return render_template("errors/500.html"), 500


def _register_context_processors(app: Flask) -> None:
    """Inject brand metadata and navigation structure into all Jinja2 templates."""

    @app.context_processor
    def inject_brand_context() -> dict[str, Any]:
        return {
            "brand": {
                "name": app.config["APP_NAME"],
                "short_name": app.config["APP_SHORT_NAME"],
                "tagline": app.config["APP_TAGLINE"],
                "secondary_tagline": app.config["APP_SECONDARY_TAGLINE"],
                "version": app.config["APP_VERSION"],
            },
            "demo_mode": is_demo_mode(),
        }


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the integrated NEXSHIELD Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )

    config_cls = get_config(config_name)
    app.config.from_object(config_cls)

    policy = TargetPolicy(
        allowed_cidrs=app.config["SCAN_ALLOWED_CIDRS"],
        allowed_hostnames=app.config["SCAN_ALLOWED_HOSTNAMES"],
        allow_private_dns=app.config["SCAN_ALLOW_PRIVATE_DNS"],
    )
    app.extensions["scan_engine"] = ScanEngine(
        policy=policy,
        default_ports=app.config["SCAN_COMMON_PORTS"],
        default_timeout=app.config["SCAN_DEFAULT_TIMEOUT"],
        max_concurrency=app.config["SCAN_MAX_CONCURRENCY"],
        max_ports=app.config["SCAN_MAX_PORTS"],
        max_duration=app.config["SCAN_MAX_DURATION_SECONDS"],
        max_banner_bytes=app.config["SCAN_MAX_BANNER_BYTES"],
        max_history=app.config["SCAN_MAX_HISTORY"],
        max_active_scans=app.config["SCAN_MAX_ACTIVE_SCANS"],
    )
    app.extensions["analysis_engine"] = AnalysisEngine(
        max_history=app.config["SCAN_MAX_HISTORY"],
    )

    _configure_logging(app)
    _register_security_headers(app)
    _register_context_processors(app)
    _register_error_handlers(app)

    from app.routes.main import main_bp
    from app.routes.assessments import assessments_bp
    from app.routes.reports import reports_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(assessments_bp)
    app.register_blueprint(reports_bp)

    app.logger.info(
        "NEXSHIELD application initialized (env_debug=%s, testing=%s)",
        app.config.get("DEBUG"),
        app.config.get("TESTING"),
    )
    return app
