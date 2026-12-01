"""Scan engine orchestration and bounded in-memory scan store."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone

from app.scanner.models import PortResult, ScanResult, TargetValidationResult
from app.scanner.port_scanner import run_port_scan
from app.scanner.validator import TargetPolicy, validate_ports, validate_target

logger = logging.getLogger("nexshield.scanner")


class DuplicateScanError(RuntimeError):
    """Raised when a scan for an overlapping validated target address is already running."""


class ScanCapacityError(RuntimeError):
    """Raised when the global concurrent active-scan limit is reached."""


class ScanEngine:
    """Coordinates target validation, port scanning, and in-memory result storage.

    Note: Results are stored in memory only (bounded by max_history) and are not
    persisted across application restarts.
    """

    def __init__(
        self,
        *,
        policy: TargetPolicy | None = None,
        default_ports: tuple[int, ...] = (21, 22, 25, 53, 80, 443, 3306, 5432, 6379, 8080),
        default_timeout: float = 1.5,
        max_concurrency: int = 20,
        max_ports: int = 100,
        max_duration: float = 30.0,
        max_banner_bytes: int = 256,
        max_history: int = 50,
        max_active_scans: int = 4,
    ) -> None:
        self.policy = policy or TargetPolicy()
        self.default_ports = default_ports
        self.default_timeout = default_timeout
        self.max_concurrency = max_concurrency
        self.max_ports = max_ports
        self.max_duration = max_duration
        self.max_banner_bytes = max_banner_bytes
        self.max_history = max_history
        self.max_active_scans = max_active_scans

        self._lock = threading.Lock()
        self._capacity_semaphore = threading.BoundedSemaphore(value=self.max_active_scans)
        self._active_addresses: set[str] = set()
        self._history: OrderedDict[str, ScanResult] = OrderedDict()

    def validate_target_only(self, raw_target: str) -> TargetValidationResult:
        """Validate a target without executing a scan."""
        return validate_target(raw_target, policy=self.policy)

    def get_scan(self, scan_id: str) -> ScanResult | None:
        """Retrieve a stored in-memory scan result by ID."""
        with self._lock:
            return self._history.get(scan_id)

    def list_scans(self) -> list[ScanResult]:
        """Return stored in-memory scan results, newest first."""
        with self._lock:
            return list(reversed(self._history.values()))

    def _store_result(self, result: ScanResult) -> None:
        with self._lock:
            self._history[result.scan_id] = result
            while len(self._history) > self.max_history:
                self._history.popitem(last=False)

    def execute_scan(
        self,
        raw_target: str,
        raw_ports: str | list[int] | tuple[int, ...] | None = None,
        *,
        identify_services: bool = True,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[ScanResult | None, str | None, str | None]:
        """Validate inputs and execute a synchronous, bounded TCP scan.

        Returns (ScanResult, error_code, error_message).
        """
        target_res = validate_target(raw_target, policy=self.policy)
        if not target_res.valid or not target_res.normalized_target or not target_res.resolved_addresses:
            logger.warning("Scan rejected during target validation: code=%s", target_res.error_code)
            return None, target_res.error_code, target_res.message

        port_res = validate_ports(
            raw_ports,
            default_ports=self.default_ports,
            max_ports=self.max_ports,
        )
        if not port_res.valid:
            logger.warning("Scan rejected during port validation: code=%s", port_res.error_code)
            return None, port_res.error_code, port_res.message

        normalized_target = target_res.normalized_target
        canonical_addresses = tuple(sorted(set(target_res.resolved_addresses)))
        # Dual-stack note: probe the first OS-resolved validated address rather than
        # multiplying scan traffic across every address family automatically.
        target_ip = target_res.resolved_addresses[0]

        if not self._capacity_semaphore.acquire(blocking=False):
            raise ScanCapacityError(
                f"Maximum concurrent active scans ({self.max_active_scans}) reached. Retry shortly."
            )

        try:
            with self._lock:
                if any(addr in self._active_addresses for addr in canonical_addresses):
                    raise DuplicateScanError(
                        f"An active scan is already running for target {normalized_target}."
                    )
                self._active_addresses.update(canonical_addresses)

            scan_id = uuid.uuid4().hex[:12]
            started_dt = datetime.now(timezone.utc)
            perf_start = time.perf_counter()
            effective_timeout = min(timeout or self.default_timeout, self.default_timeout)

            logger.info(
                "Scan started: scan_id=%s target=%s scanned_ip=%s port_count=%d",
                scan_id,
                normalized_target,
                target_ip,
                len(port_res.ports),
            )

            try:
                port_results, status = run_port_scan(
                    target_ip,
                    port_res.ports,
                    timeout=effective_timeout,
                    max_concurrency=self.max_concurrency,
                    max_duration=self.max_duration,
                    identify=identify_services,
                    max_banner_bytes=self.max_banner_bytes,
                    cancel_event=cancel_event,
                )
            finally:
                with self._lock:
                    self._active_addresses.difference_update(canonical_addresses)
        finally:
            self._capacity_semaphore.release()

        completed_dt = datetime.now(timezone.utc)
        duration_ms = round((time.perf_counter() - perf_start) * 1000.0, 2)

        open_count = sum(1 for r in port_results if r.state == "open")
        closed_count = sum(1 for r in port_results if r.state == "closed")
        filtered_count = sum(1 for r in port_results if r.state == "filtered_or_unreachable")
        error_count = sum(1 for r in port_results if r.state == "error")

        error_summary: str | None = None
        if status == "timed_out":
            error_summary = "Scan reached maximum allowed duration; partial results preserved."
        elif status == "cancelled":
            error_summary = "Scan was cancelled; partial results preserved."

        result = ScanResult(
            scan_id=scan_id,
            target=normalized_target,
            validated_addresses=canonical_addresses,
            scanned_address=target_ip,
            status=status,
            started_at=started_dt.isoformat(),
            completed_at=completed_dt.isoformat(),
            duration_ms=duration_ms,
            requested_ports=port_res.ports,
            total_ports_checked=len(port_results),
            open_count=open_count,
            closed_count=closed_count,
            filtered_or_unreachable_count=filtered_count,
            error_count=error_count,
            port_results=tuple(port_results),
            error_summary=error_summary,
        )
        self._store_result(result)

        logger.info(
            "Scan completed: scan_id=%s status=%s checked=%d open=%d closed=%d filtered=%d errors=%d",
            scan_id,
            status,
            result.total_ports_checked,
            open_count,
            closed_count,
            filtered_count,
            error_count,
        )
        return result, None, None
