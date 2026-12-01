"""Phase 2 scaffold tests for NEXSHIELD."""

from __future__ import annotations

import pytest

from app import create_app


@pytest.fixture()
def app():
    """Create a Flask application configured for testing."""
    application = create_app("testing")
    yield application


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()


def test_app_creation(app):
    assert app is not None
    assert app.config["TESTING"] is True
    assert app.config["DEBUG"] is False
    assert app.config["APP_NAME"] == "NEXSHIELD"


def test_production_requires_secret_key(monkeypatch):
    monkeypatch.delenv("NEXSHIELD_SECRET_KEY", raising=False)
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="NEXSHIELD_SECRET_KEY"):
        create_app("production")


def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload == {
        "status": "ok",
        "service": "NEXSHIELD",
        "short_name": "NEX",
        "version": "0.3.0-scanner",
    }
    assert "SECRET_KEY" not in payload


def test_command_center_empty_state(client):
    response = client.get("/")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "NEXSHIELD" in body
    assert "No assessments have been performed yet." in body


@pytest.mark.parametrize(
    "path",
    [
        "/configuration",
        "/assessments/new",
        "/assessments/live",
        "/assessments/ports",
        "/assessments/exposures",
        "/assessments/archive",
        "/reports/",
    ],
)
def test_navigation_routes(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert "NEXSHIELD" in response.get_data(as_text=True)


def test_404_handler_html_and_json(client):
    html_res = client.get("/nonexistent-route")
    assert html_res.status_code == 404
    assert "HTTP 404 // NOT FOUND" in html_res.get_data(as_text=True)

    json_res = client.get("/nonexistent-route", headers={"Accept": "application/json"})
    assert json_res.status_code == 404
    assert json_res.get_json()["code"] == 404


def test_500_handler_hides_stack_trace():
    app = create_app("testing")
    app.config["TESTING"] = False
    app.config["PROPAGATE_EXCEPTIONS"] = False

    @app.get("/_test_boom")
    def _boom():
        raise RuntimeError("Simulated internal failure")

    client = app.test_client()
    res = client.get("/_test_boom")
    assert res.status_code == 500
    body = res.get_data(as_text=True)
    assert "HTTP 500 // INTERNAL ERROR" in body
    assert "Simulated internal failure" not in body


@pytest.mark.parametrize(
    "static_path",
    [
        "/static/css/tokens.css",
        "/static/css/base.css",
        "/static/css/layout.css",
        "/static/js/app.js",
        "/static/brand/nexshield-icon.svg",
        "/static/brand/favicon.svg",
    ],
)
def test_static_asset_delivery(client, static_path):
    response = client.get(static_path)
    assert response.status_code == 200
    response.close()
