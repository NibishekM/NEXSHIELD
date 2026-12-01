"""Conservative, non-destructive protocol identification for open TCP ports."""

from __future__ import annotations

import re
import socket

from app.scanner.models import ServiceIdentification

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_WHITESPACE_RE = re.compile(r"\s+")


def sanitize_banner(raw: bytes, max_bytes: int = 256) -> str:
    """Decode and sanitize a raw network banner, stripping control characters."""
    if not raw:
        return ""
    clipped = raw[:max_bytes]
    decoded = clipped.decode("utf-8", errors="replace")
    cleaned = _CONTROL_CHARS_RE.sub(" ", decoded)
    collapsed = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return collapsed[:max_bytes]


def _classify_passive_banner(raw: bytes, banner: str) -> ServiceIdentification | None:
    """Classify a banner-first protocol response from observed protocol bytes."""
    upper = banner.upper()

    if banner.startswith("SSH-"):
        return ServiceIdentification(
            service="ssh",
            confidence="confirmed",
            banner=banner,
            evidence="SSH protocol identification banner observed.",
        )

    if upper.startswith("HTTP/1.") or upper.startswith("HTTP/2"):
        return ServiceIdentification(
            service="http",
            confidence="confirmed",
            banner=banner,
            evidence="HTTP response status line observed.",
        )

    if banner.startswith("220") and ("SMTP" in upper or "ESMTP" in upper):
        return ServiceIdentification(
            service="smtp",
            confidence="confirmed",
            banner=banner,
            evidence="SMTP 220 greeting banner observed.",
        )

    if banner.startswith("220") and ("FTP" in upper or "VSFTPD" in upper or "PROFTPD" in upper or "FILEZILLA" in upper):
        return ServiceIdentification(
            service="ftp",
            confidence="confirmed",
            banner=banner,
            evidence="FTP 220 greeting banner observed.",
        )

    if banner.startswith(("+PONG", "-ERR", "-NOAUTH")):
        return ServiceIdentification(
            service="redis",
            confidence="confirmed",
            banner=banner,
            evidence="Redis RESP protocol response observed.",
        )

    # MySQL initial handshake packet: 3-byte length + 1-byte seq (0x00) + protocol version (0x0a)
    if len(raw) >= 6 and raw[3] == 0 and raw[4] == 10:
        return ServiceIdentification(
            service="mysql",
            confidence="confirmed",
            banner=banner or None,
            evidence="MySQL v10 initial handshake packet observed.",
        )

    return None


def identify_service(
    sock: socket.socket,
    *,
    timeout: float = 1.5,
    max_banner_bytes: int = 256,
) -> ServiceIdentification:
    """Perform minimal, non-destructive service identification on a connected socket.

    Never assumes a service from the port number alone; returns 'unknown' when
    protocol evidence is inconclusive.
    """
    read_timeout = min(timeout, 0.5)
    sock.settimeout(read_timeout)

    raw_passive = b""
    try:
        raw_passive = sock.recv(max_banner_bytes)
    except (TimeoutError, socket.timeout, OSError):
        raw_passive = b""

    if raw_passive:
        banner = sanitize_banner(raw_passive, max_banner_bytes)
        matched = _classify_passive_banner(raw_passive, banner)
        if matched is not None:
            return matched
        return ServiceIdentification(
            service="unknown",
            confidence="inconclusive",
            banner=banner or None,
            evidence="Unrecognized banner received; service could not be confirmed.",
        )

    # Minimal non-destructive HTTP HEAD probe for silent request-response services
    try:
        sock.settimeout(timeout)
        sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        raw_probe = sock.recv(max_banner_bytes)
    except (TimeoutError, socket.timeout, OSError):
        return ServiceIdentification(
            service="unknown",
            confidence="inconclusive",
            banner=None,
            evidence="No protocol banner or response observed within timeout.",
        )

    if not raw_probe:
        return ServiceIdentification(
            service="unknown",
            confidence="inconclusive",
            banner=None,
            evidence="Connection closed without protocol banner.",
        )

    probe_banner = sanitize_banner(raw_probe, max_banner_bytes)
    matched = _classify_passive_banner(raw_probe, probe_banner)
    if matched is not None:
        return matched

    return ServiceIdentification(
        service="unknown",
        confidence="inconclusive",
        banner=probe_banner or None,
        evidence="Response did not match a confirmed protocol signature.",
    )
