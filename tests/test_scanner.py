"""Phase 3 automated tests for NEXSHIELD Core Scanner Engine.

All network tests use controlled local loopback sockets or mocks.
No public targets are ever contacted.
"""

from __future__ import annotations

import socket
import threading
import time
from unittest.mock import patch

import pytest

from app import create_app
from app.scanner import DuplicateScanError, ScanCapacityError, ScanEngine, TargetPolicy, validate_ports, validate_target
from app.scanner.models import PortResult
from app.scanner.port_scanner import run_port_scan, scan_port
from app.scanner.service_probe import identify_service, sanitize_banner


# ---------------------------------------------------------------------------
# Helpers: Controlled Local Loopback Test Servers
# ---------------------------------------------------------------------------

def _start_tcp_server(handler):
    """Start a single-shot/multi-accept local TCP server on 127.0.0.1:0."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    port = server.getsockname()[1]
    stop_event = threading.Event()

    def _serve():
        server.settimeout(0.2)
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                handler(conn)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return server, port, stop_event, thread


def _get_closed_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---------------------------------------------------------------------------
# 1. Target Validation Tests
# ---------------------------------------------------------------------------

def test_target_validation_valid_local_and_private():
    for target in ("localhost", "127.0.0.1", "::1", "10.0.0.5", "172.16.4.2", "192.168.1.50", "fd00::1"):
        res = validate_target(target)
        assert res.valid is True, f"Expected valid for {target}, got {res}"
        assert len(res.resolved_addresses) >= 1


@pytest.mark.parametrize(
    "public_or_invalid_ip",
    [
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700:4700::1111",
        "::ffff:8.8.8.8",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "169.254.1.1",
        "255.255.255.255",
    ],
)
def test_target_validation_rejects_public_and_unsuitable_ips(public_or_invalid_ip):
    res = validate_target(public_or_invalid_ip)
    assert res.valid is False
    assert res.error_code == "TARGET_OUT_OF_SCOPE"


def test_target_validation_rejects_public_hostname_via_mock_dns():
    def fake_resolver(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    res = validate_target("example.com", resolver=fake_resolver)
    assert res.valid is False
    assert res.error_code == "TARGET_OUT_OF_SCOPE"


def test_target_validation_rejects_mixed_private_and_public_dns():
    def mixed_resolver(host, port, type=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
        ]

    res = validate_target("lab-host.internal", resolver=mixed_resolver)
    assert res.valid is False
    assert res.error_code == "TARGET_OUT_OF_SCOPE"


def test_target_validation_handles_dns_failure_safely():
    def failing_resolver(host, port, type=0):
        raise socket.gaierror("Name or service not known")

    res = validate_target("missing.local", resolver=failing_resolver)
    assert res.valid is False
    assert res.error_code == "DNS_RESOLUTION_FAILED"


@pytest.mark.parametrize(
    "malformed",
    ["", "   ", "http://127.0.0.1", "127.0.0.1:80", "localhost/api", "127.0.0.1;id", "bad_host", None, 123],
)
def test_target_validation_rejects_malformed_inputs(malformed):
    res = validate_target(malformed)  # type: ignore[arg-type]
    assert res.valid is False
    assert res.error_code in {"EMPTY_TARGET", "MALFORMED_TARGET", "INVALID_TARGET_TYPE"}


# ---------------------------------------------------------------------------
# 2. Port Validation Tests
# ---------------------------------------------------------------------------

def test_port_validation_valid_cases():
    r1 = validate_ports("80", default_ports=(80,), max_ports=10)
    assert r1.valid and r1.ports == (80,)

    r2 = validate_ports("8000-8003", default_ports=(80,), max_ports=10)
    assert r2.valid and r2.ports == (8000, 8001, 8002, 8003)

    r3 = validate_ports("443, 22, 80, 22", default_ports=(80,), max_ports=10)
    assert r3.valid and r3.ports == (22, 80, 443)

    r4 = validate_ports([8080, 80, 8080], default_ports=(80,), max_ports=10)
    assert r4.valid and r4.ports == (80, 8080)


@pytest.mark.parametrize(
    "bad_ports",
    ["0", "65536", "80-20", "80-", "-80", "abc", "80,,443", "", [], [0], [True], "1-20"],
)
def test_port_validation_rejects_invalid_and_excessive(bad_ports):
    res = validate_ports(bad_ports, default_ports=(80,), max_ports=10)
    assert res.valid is False


# ---------------------------------------------------------------------------
# 3. TCP Scanner Tests
# ---------------------------------------------------------------------------

def test_tcp_scanner_open_and_closed_ports():
    server, open_port, stop_ev, thread = _start_tcp_server(lambda c: None)
    closed_port = _get_closed_port()
    try:
        open_res = scan_port("127.0.0.1", open_port, timeout=0.5, identify=False)
        assert open_res.state == "open"
        assert open_res.port == open_port

        closed_res = scan_port("127.0.0.1", closed_port, timeout=3.0, identify=False)
        assert closed_res.state == "closed"
        assert closed_res.port == closed_port
    finally:
        stop_ev.set()
        server.close()
        thread.join(timeout=1.0)


def test_tcp_scanner_timeout_and_socket_cleanup():
    closed_flags = []

    class FakeSocket:
        def settimeout(self, t):
            pass

        def connect(self, addr):
            raise TimeoutError("timed out")

        def close(self):
            closed_flags.append(True)

    with patch("app.scanner.port_scanner.socket.socket", return_value=FakeSocket()):
        res = scan_port("127.0.0.1", 80, timeout=0.1, identify=False)

    assert res.state == "filtered_or_unreachable"
    assert res.error_code == "CONNECTION_TIMEOUT"
    assert closed_flags == [True]


def test_tcp_scanner_unexpected_error_and_partial_scan():
    server, open_port, stop_ev, thread = _start_tcp_server(lambda c: None)
    try:
        with patch("app.scanner.port_scanner.scan_port") as mock_scan:
            from app.scanner.models import PortResult

            mock_scan.side_effect = [
                PortResult(port=open_port, protocol="tcp", state="open"),
                PortResult(port=81, protocol="tcp", state="error", error_code="SOCKET_ERROR"),
            ]
            results, status = run_port_scan("127.0.0.1", (open_port, 81), max_concurrency=2)
            assert status == "completed"
            assert len(results) == 2
            assert results[0].state == "open"
            assert results[1].state == "error"
    finally:
        stop_ev.set()
        server.close()
        thread.join(timeout=1.0)


def test_tcp_scanner_cancellation():
    cancel = threading.Event()
    cancel.set()
    results, status = run_port_scan("127.0.0.1", (80, 443), cancel_event=cancel)
    assert status == "cancelled"
    assert len(results) <= 2


# ---------------------------------------------------------------------------
# 4. Service Identification Tests
# ---------------------------------------------------------------------------

def test_service_identification_http_and_ssh_and_unknown():
    def http_handler(conn: socket.socket):
        conn.recv(256)
        conn.sendall(b"HTTP/1.0 200 OK\r\nServer: NexTest\r\n\r\n")

    def ssh_handler(conn: socket.socket):
        conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")

    def unknown_handler(conn: socket.socket):
        conn.sendall(b"CUSTOM-BIN-\x00\x01\x02HELLO\r\n")

    s_http, p_http, ev_http, t_http = _start_tcp_server(http_handler)
    s_ssh, p_ssh, ev_ssh, t_ssh = _start_tcp_server(ssh_handler)
    s_unk, p_unk, ev_unk, t_unk = _start_tcp_server(unknown_handler)

    try:
        r_http = scan_port("127.0.0.1", p_http, timeout=1.0, identify=True)
        assert r_http.state == "open"
        assert r_http.service == "http"
        assert "HTTP/1.0 200 OK" in (r_http.banner or "")

        r_ssh = scan_port("127.0.0.1", p_ssh, timeout=1.0, identify=True)
        assert r_ssh.state == "open"
        assert r_ssh.service == "ssh"
        assert "SSH-2.0-OpenSSH_9.6" in (r_ssh.banner or "")

        r_unk = scan_port("127.0.0.1", p_unk, timeout=1.0, identify=True)
        assert r_unk.state == "open"
        assert r_unk.service == "unknown"
        assert "\x00" not in (r_unk.banner or "")
    finally:
        for ev, srv, thr in [(ev_http, s_http, t_http), (ev_ssh, s_ssh, t_ssh), (ev_unk, s_unk, t_unk)]:
            ev.set()
            srv.close()
            thr.join(timeout=1.0)


def test_banner_sanitization_and_length_limit():
    raw = b"SSH-2.0-Test\x00\x07\x1b[31m" + (b"A" * 500)
    sanitized = sanitize_banner(raw, max_bytes=64)
    assert len(sanitized) <= 64
    assert "\x00" not in sanitized
    assert "\x07" not in sanitized


def test_service_identification_timeout_returns_unknown():
    class SilentSocket:
        def settimeout(self, t):
            pass

        def recv(self, n):
            raise TimeoutError("timed out")

        def sendall(self, data):
            pass

    ident = identify_service(SilentSocket(), timeout=0.1)  # type: ignore[arg-type]
    assert ident.service == "unknown"
    assert ident.confidence == "inconclusive"


# ---------------------------------------------------------------------------
# 5. Flask Integration Tests
# ---------------------------------------------------------------------------

def test_flask_scan_lifecycle_and_validation():
    app = create_app("testing")
    client = app.test_client()

    server, open_port, stop_ev, thread = _start_tcp_server(lambda c: c.sendall(b"SSH-2.0-Test\r\n"))
    try:
        res = client.post(
            "/assessments/api/scans",
            json={"target": "127.0.0.1", "ports": str(open_port)},
        )
        assert res.status_code == 201
        data = res.get_json()
        assert data["status"] == "ok"
        assert data["persistent"] is False
        scan = data["scan"]
        assert scan["open_count"] == 1
        assert scan["port_results"][0]["service"] == "ssh"

        get_res = client.get(f"/assessments/api/scans/{scan['scan_id']}")
        assert get_res.status_code == 200
        assert get_res.get_json()["scan"]["scan_id"] == scan["scan_id"]

        list_res = client.get("/assessments/api/scans")
        assert list_res.status_code == 200
        assert len(list_res.get_json()["scans"]) == 1
    finally:
        stop_ev.set()
        server.close()
        thread.join(timeout=1.0)


def test_flask_rejects_public_target_and_bad_ports_and_unknown_scan():
    app = create_app("testing")
    client = app.test_client()

    bad_target = client.post("/assessments/api/scans", json={"target": "8.8.8.8", "ports": "80"})
    assert bad_target.status_code == 400
    assert bad_target.get_json()["error_code"] == "TARGET_OUT_OF_SCOPE"

    bad_ports = client.post("/assessments/api/scans", json={"target": "127.0.0.1", "ports": "0"})
    assert bad_ports.status_code == 400

    bad_json = client.post("/assessments/api/scans", data="not-json", content_type="text/plain")
    assert bad_json.status_code == 400

    unknown = client.get("/assessments/api/scans/000000000000")
    assert unknown.status_code == 404


def test_duplicate_active_scan_returns_409():
    app = create_app("testing")
    engine: ScanEngine = app.extensions["scan_engine"]
    engine._active_addresses.add("127.0.0.1")
    try:
        client = app.test_client()
        res = client.post("/assessments/api/scans", json={"target": "127.0.0.1", "ports": "80"})
        assert res.status_code == 409
        assert res.get_json()["error_code"] == "DUPLICATE_SCAN"
    finally:
        engine._active_addresses.discard("127.0.0.1")


# ---------------------------------------------------------------------------
# 6. Phase 3.2 Remediation Tests (Aliases, Concurrency, Capacity, IPv6, Deadline)
# ---------------------------------------------------------------------------

def test_concurrent_duplicate_alias_localhost_vs_ipv4_and_ipv6():
    """Simultaneous scans for localhost vs 127.0.0.1 and localhost vs ::1 must collide."""
    for alias in ("127.0.0.1", "::1"):
        engine = ScanEngine(max_active_scans=4)
        entered = threading.Event()
        release = threading.Event()

        def controlled_scan(target_ip, ports, **kwargs):
            entered.set()
            release.wait(timeout=2.0)
            return [PortResult(port=p, protocol="tcp", state="closed") for p in ports], "completed"

        outcomes = {}

        def run_first():
            res, _, _ = engine.execute_scan("localhost", "80")
            outcomes["first"] = res

        def run_second():
            entered.wait(timeout=2.0)
            try:
                engine.execute_scan(alias, "80")
                outcomes["second"] = "unexpected_success"
            except DuplicateScanError:
                outcomes["second"] = "duplicate_rejected"

        with patch("app.scanner.engine.run_port_scan", side_effect=controlled_scan):
            t1 = threading.Thread(target=run_first)
            t2 = threading.Thread(target=run_second)
            t1.start()
            t2.start()
            t2.join(timeout=2.0)
            release.set()
            t1.join(timeout=2.0)

        assert outcomes["first"] is not None
        assert outcomes["second"] == "duplicate_rejected"
        assert len(engine._active_addresses) == 0


def test_concurrent_overlapping_hostnames_rejected_and_cleaned_up():
    """Two hostnames with overlapping resolved IP sets cannot run concurrently."""
    engine = ScanEngine(max_active_scans=4)
    entered = threading.Event()
    release = threading.Event()

    def fake_validate(raw_target, policy=None):
        from app.scanner.models import TargetValidationResult
        if raw_target == "host-a.local":
            return TargetValidationResult(True, "host-a.local", ("192.168.1.10", "192.168.1.20"))
        return TargetValidationResult(True, "host-b.local", ("192.168.1.20", "192.168.1.30"))

    def controlled_scan(target_ip, ports, **kwargs):
        entered.set()
        release.wait(timeout=2.0)
        return [], "completed"

    outcomes = {}

    def run_a():
        res, _, _ = engine.execute_scan("host-a.local", "80")
        outcomes["a"] = res

    def run_b():
        entered.wait(timeout=2.0)
        try:
            engine.execute_scan("host-b.local", "80")
            outcomes["b"] = "unexpected"
        except DuplicateScanError:
            outcomes["b"] = "duplicate_rejected"

    with (
        patch("app.scanner.engine.validate_target", side_effect=fake_validate),
        patch("app.scanner.engine.run_port_scan", side_effect=controlled_scan),
    ):
        t1 = threading.Thread(target=run_a)
        t2 = threading.Thread(target=run_b)
        t1.start()
        t2.start()
        t2.join(timeout=2.0)
        release.set()
        t1.join(timeout=2.0)

    assert outcomes["a"] is not None
    assert outcomes["b"] == "duplicate_rejected"
    assert len(engine._active_addresses) == 0


def test_reservation_and_capacity_released_after_scan_exception():
    engine = ScanEngine(max_active_scans=1)
    with patch("app.scanner.engine.run_port_scan", side_effect=RuntimeError("boom")):
        with pytest.raises(RuntimeError, match="boom"):
            engine.execute_scan("127.0.0.1", "80")

    assert len(engine._active_addresses) == 0
    # Capacity slot must be free for a subsequent scan
    with patch("app.scanner.engine.run_port_scan", return_value=([], "completed")):
        res, err_code, _ = engine.execute_scan("127.0.0.1", "80")
        assert err_code is None
        assert res is not None


def test_global_concurrent_scan_limit_and_429_response():
    app = create_app("testing")
    app.extensions["scan_engine"] = ScanEngine(max_active_scans=2)
    engine: ScanEngine = app.extensions["scan_engine"]

    entered_count = 0
    count_lock = threading.Lock()
    both_entered = threading.Event()
    release = threading.Event()

    def controlled_scan(target_ip, ports, **kwargs):
        nonlocal entered_count
        with count_lock:
            entered_count += 1
            if entered_count == 2:
                both_entered.set()
        release.wait(timeout=2.0)
        return [], "completed"

    with patch("app.scanner.engine.run_port_scan", side_effect=controlled_scan):
        t1 = threading.Thread(target=engine.execute_scan, args=("10.0.0.1", "80"))
        t2 = threading.Thread(target=engine.execute_scan, args=("10.0.0.2", "80"))
        t1.start()
        t2.start()
        assert both_entered.wait(timeout=2.0)

        client = app.test_client()
        res_429 = client.post("/assessments/api/scans", json={"target": "10.0.0.3", "ports": "80"})
        assert res_429.status_code == 429
        assert res_429.get_json()["error_code"] == "SCAN_CAPACITY_EXCEEDED"

        release.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)

    # All slots released after active scans finish
    with patch("app.scanner.engine.run_port_scan", return_value=([], "completed")):
        res_ok, _, _ = engine.execute_scan("10.0.0.3", "80")
        assert res_ok is not None


def test_ipv6_loopback_live_scan():
    """Verify AF_INET6 live socket scanning against ::1."""
    try:
        srv6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        srv6.bind(("::1", 0))
        srv6.listen(2)
    except OSError:
        pytest.skip("OS does not support IPv6 ::1 loopback sockets")

    port6 = srv6.getsockname()[1]
    stop_ev = threading.Event()

    def serve6():
        srv6.settimeout(0.2)
        while not stop_ev.is_set():
            try:
                conn, _ = srv6.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.sendall(b"SSH-2.0-IPv6LoopbackTest\r\n")
            finally:
                conn.close()

    thr = threading.Thread(target=serve6, daemon=True)
    thr.start()
    try:
        res = scan_port("::1", port6, timeout=1.0, identify=True)
        assert res.state == "open"
        assert res.service == "ssh"
        assert "SSH-2.0-IPv6LoopbackTest" in (res.banner or "")
    finally:
        stop_ev.set()
        srv6.close()
        thr.join(timeout=1.0)


def test_run_port_scan_deadline_timeout_and_cancel_propagation():
    """Deterministic test for max_duration timeout, cancel propagation, and partial results."""
    slow_release = threading.Event()
    observed_cancel_events: list[threading.Event] = []

    def mock_scan_port(target_ip, port, *, cancel_event=None, **kwargs):
        if cancel_event is not None:
            observed_cancel_events.append(cancel_event)
        if port == 80:
            return PortResult(port=80, protocol="tcp", state="open", service="http")
        # Port 81 blocks until released (simulating a stalled socket within timeout)
        slow_release.wait(timeout=2.0)
        return PortResult(port=81, protocol="tcp", state="filtered_or_unreachable")

    try:
        with patch("app.scanner.port_scanner.scan_port", side_effect=mock_scan_port):
            started = time.perf_counter()
            results, status = run_port_scan(
                "127.0.0.1",
                (80, 81, 82),
                max_concurrency=2,
                max_duration=0.15,
            )
            elapsed = time.perf_counter() - started
        assert elapsed < 1.0
        assert not slow_release.is_set()
        assert status == "timed_out"
        assert any(r.port == 80 and r.state == "open" for r in results)
        assert len(observed_cancel_events) >= 1
        assert all(ev.is_set() for ev in observed_cancel_events)
    finally:
        slow_release.set()


def test_dual_stack_hostname_reports_scanned_address():
    engine = ScanEngine()
    with patch("app.scanner.engine.run_port_scan", return_value=([], "completed")):
        res, err_code, _ = engine.execute_scan("localhost", "80")
    assert err_code is None
    assert res is not None
    assert res.scanned_address in res.validated_addresses
    assert res.to_dict()["scanned_address"] == res.scanned_address
