"""Conservative fingerprint and evidence interpretation from observed banners."""

from __future__ import annotations

import re
from dataclasses import dataclass

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_WHITESPACE_RE = re.compile(r"\s+")

# Conservative banner patterns (only extract explicit version tokens)
_OPENSSH_RE = re.compile(r"\bOpenSSH[_/](\d+\.\d+(?:\.\d+)?(?:p\d+)?)", re.IGNORECASE)
_APACHE_RE = re.compile(r"\bApache/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_NGINX_RE = re.compile(r"\bnginx/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_VSFTPD_RE = re.compile(r"\bvsFTPd\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)

_SERVICE_PRODUCT_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "ssh": (("openssh", _OPENSSH_RE),),
    "http": (("apache_http_server", _APACHE_RE), ("nginx", _NGINX_RE)),
    "ftp": (("vsftpd", _VSFTPD_RE),),
}


@dataclass(frozen=True)
class ExtractedFingerprint:
    """Normalized service fingerprint extracted strictly from observed banner text."""

    service: str
    product: str | None
    version: str | None
    sanitized_banner: str
    is_ambiguous_version: bool


def sanitize_evidence(text: str | None, max_len: int = 256) -> str:
    """Strip control characters, collapse whitespace, and bound evidence length."""
    if not text:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", text)
    collapsed = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return collapsed[:max_len]


def extract_fingerprint(service: str, banner: str | None) -> ExtractedFingerprint:
    """Extract conservative product/version metadata from an observed banner.

    Never infers product or version from port numbers.
    """
    clean_banner = sanitize_evidence(banner)
    if not clean_banner:
        return ExtractedFingerprint(
            service=service,
            product=None,
            version=None,
            sanitized_banner="",
            is_ambiguous_version=True,
        )

    patterns = _SERVICE_PRODUCT_PATTERNS.get(service.lower(), ())
    for product_name, pattern in patterns:
        match = pattern.search(clean_banner)
        if match:
            return ExtractedFingerprint(
                service=service,
                product=product_name,
                version=match.group(1),
                sanitized_banner=clean_banner,
                is_ambiguous_version=False,
            )

    return ExtractedFingerprint(
        service=service,
        product=None,
        version=None,
        sanitized_banner=clean_banner,
        is_ambiguous_version=True,
    )
