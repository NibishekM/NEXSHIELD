"""Controlled, bounded TCP connect port scanner."""

from __future__ import annotations

import errno
import socket
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait

from app.scanner.models import PortResult
from app.scanner.service_probe import identify_service

_UNREACHABLE_ERRNOS = {
    getattr(errno, "ETIMEDOUT", 110),
    getattr(errno, "EHOSTUNREACH", 113),
    getattr(errno, "ENETUNREACH", 101),
    getattr(errno, "WSAETIMEDOUT", 10060),
    getattr(errno, "WSAEHOSTUNREACH", 10065),
    getattr(errno, "WSAENETUNREACH", 10051),
}

_REFUSED_ERRNOS = {
    getattr(errno, "ECONNREFUSED", 111),
    getattr(errno, "WSAECONNREFUSED", 10061),
}


def scan_port(
    target_ip: str,
    port: int,
    *,
    timeout: float = 1.5,
    identify: bool = True,
    max_banner_bytes: int = 256,
    cancel_event: threading.Event | None = None,
) -> PortResult:
    """Probe a single TCP port using a direct connection to an already-validated IP."""
    if cancel_event is not None and cancel_event.is_set():
        return PortResult(
            port=port,
            protocol="tcp",
            state="error",
            service="unknown",
            evidence="Scan cancelled before port probe.",
            duration_ms=0.0,
            error_code="SCAN_CANCELLED",
        )

    family = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
    start = time.perf_counter()
    sock: socket.socket | None = None

    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target_ip, port))

        service = "unknown"
        banner: str | None = None
        evidence = "TCP connection established."

        if identify:
            ident = identify_service(sock, timeout=timeout, max_banner_bytes=max_banner_bytes)
            service = ident.service
            banner = ident.banner
            evidence = f"TCP connection established. {ident.evidence}".strip()

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return PortResult(
            port=port,
            protocol="tcp",
            state="open",
            service=service,
            banner=banner,
            evidence=evidence,
            duration_ms=elapsed_ms,
        )

    except ConnectionRefusedError:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return PortResult(
            port=port,
            protocol="tcp",
            state="closed",
            service="unknown",
            evidence="TCP connection explicitly refused.",
            duration_ms=elapsed_ms,
        )

    except (TimeoutError, socket.timeout):
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return PortResult(
            port=port,
            protocol="tcp",
            state="filtered_or_unreachable",
            service="unknown",
            evidence="TCP connection timed out; port may be filtered or host unreachable.",
            duration_ms=elapsed_ms,
            error_code="CONNECTION_TIMEOUT",
        )

    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if exc.errno in _REFUSED_ERRNOS:
            return PortResult(
                port=port,
                protocol="tcp",
                state="closed",
                service="unknown",
                evidence="TCP connection explicitly refused.",
                duration_ms=elapsed_ms,
            )
        if exc.errno in _UNREACHABLE_ERRNOS:
            return PortResult(
                port=port,
                protocol="tcp",
                state="filtered_or_unreachable",
                service="unknown",
                evidence="Network or host unreachable during TCP probe.",
                duration_ms=elapsed_ms,
                error_code="HOST_UNREACHABLE",
            )
        return PortResult(
            port=port,
            protocol="tcp",
            state="error",
            service="unknown",
            evidence="Unexpected socket error during TCP probe.",
            duration_ms=elapsed_ms,
            error_code="SOCKET_ERROR",
        )

    except Exception:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return PortResult(
            port=port,
            protocol="tcp",
            state="error",
            service="unknown",
            evidence="Unexpected internal error during TCP probe.",
            duration_ms=elapsed_ms,
            error_code="UNEXPECTED_ERROR",
        )

    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def run_port_scan(
    target_ip: str,
    ports: tuple[int, ...],
    *,
    timeout: float = 1.5,
    max_concurrency: int = 20,
    max_duration: float = 30.0,
    identify: bool = True,
    max_banner_bytes: int = 256,
    cancel_event: threading.Event | None = None,
) -> tuple[list[PortResult], str]:
    """Scan bounded ports with capped concurrency, deadline enforcement, and partial-result preservation."""
    if not ports:
        return [], "completed"

    worker_count = max(1, min(max_concurrency, len(ports)))
    deadline = time.monotonic() + max_duration
    effective_cancel = cancel_event if cancel_event is not None else threading.Event()
    results_by_port: dict[int, PortResult] = {}
    status = "completed"

    executor = ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="nex-scan")
    try:
        future_to_port: dict[Future[PortResult], int] = {
            executor.submit(
                scan_port,
                target_ip,
                port,
                timeout=timeout,
                identify=identify,
                max_banner_bytes=max_banner_bytes,
                cancel_event=effective_cancel,
            ): port
            for port in ports
        }

        pending = set(future_to_port.keys())
        while pending:
            if effective_cancel.is_set():
                status = "cancelled"
                break

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                status = "timed_out"
                effective_cancel.set()
                break

            done, pending = wait(
                pending,
                timeout=min(0.25, remaining),
                return_when=FIRST_COMPLETED,
            )
            for fut in done:
                port = future_to_port[fut]
                try:
                    results_by_port[port] = fut.result()
                except Exception:
                    results_by_port[port] = PortResult(
                        port=port,
                        protocol="tcp",
                        state="error",
                        service="unknown",
                        evidence="Worker failed unexpectedly during port scan.",
                        duration_ms=0.0,
                        error_code="WORKER_ERROR",
                    )

        for fut in pending:
            fut.cancel()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    ordered_results = [results_by_port[p] for p in ports if p in results_by_port]
    return ordered_results, status
