"""Structured CVE and security advisory catalog interface.

By default, NEXSHIELD ships with an empty local catalog and never fabricates
CVEs or makes live external API calls during ordinary scans.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.analyzer.models import SEVERITIES

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,3}$")


def parse_version_tuple(version: str | None) -> tuple[int, ...] | None:
    """Parse a strict numeric version string (e.g. '8.9' or '2.4.49') into an int tuple."""
    if not version or not isinstance(version, str):
        return None
    cleaned = version.strip()
    if not _VERSION_RE.match(cleaned):
        return None
    parts = [int(p) for p in cleaned.split(".")]
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts)


@dataclass(frozen=True)
class AdvisoryRecord:
    """Authoritative advisory record for version-range correlation."""

    cve_id: str
    product: str
    severity: str
    title: str
    summary: str
    remediation: str
    source: str
    reference_url: str
    cvss_score: float | None = None
    affected_min_inclusive: str | None = None
    affected_max_exclusive: str | None = None
    affected_versions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not _CVE_RE.match(self.cve_id):
            raise ValueError(f"Invalid CVE identifier: {self.cve_id!r}")
        if not isinstance(self.product, str) or not self.product.strip():
            raise ValueError("AdvisoryRecord requires a non-empty product name.")
        if self.severity not in SEVERITIES:
            raise ValueError(f"Invalid advisory severity: {self.severity!r}")
        if self.cvss_score is not None and not (0.0 <= self.cvss_score <= 10.0):
            raise ValueError(f"Invalid CVSS score: {self.cvss_score!r}")
        if not self.source.strip() or not self.reference_url.startswith(("https://", "http://")):
            raise ValueError("AdvisoryRecord requires a valid source and reference_url.")

        min_v = None
        max_v = None
        if self.affected_min_inclusive is not None:
            min_v = parse_version_tuple(self.affected_min_inclusive)
            if min_v is None:
                raise ValueError(f"Invalid affected_min_inclusive version: {self.affected_min_inclusive!r}")
        if self.affected_max_exclusive is not None:
            max_v = parse_version_tuple(self.affected_max_exclusive)
            if max_v is None:
                raise ValueError(f"Invalid affected_max_exclusive version: {self.affected_max_exclusive!r}")
        if min_v is not None and max_v is not None and min_v >= max_v:
            raise ValueError("affected_min_inclusive must be strictly less than affected_max_exclusive.")

        for ver in self.affected_versions:
            if parse_version_tuple(ver) is None:
                raise ValueError(f"Invalid affected_versions entry: {ver!r}")


@dataclass(frozen=True)
class AdvisoryMatch:
    """Result of matching an extracted banner version against an AdvisoryRecord."""

    record: AdvisoryRecord
    matched_version: str
    match_type: str = "potential_banner_version_match"


class AdvisoryCatalog:
    """In-memory interface for structured local advisory records."""

    def __init__(self, records: tuple[AdvisoryRecord, ...] = ()) -> None:
        self._records: tuple[AdvisoryRecord, ...] = tuple(records)

    @property
    def record_count(self) -> int:
        return len(self._records)

    @property
    def coverage_status(self) -> str:
        if not self._records:
            return "unavailable_no_local_feed"
        return "local_catalog_active"

    def match(self, product: str | None, version: str | None) -> list[AdvisoryMatch]:
        """Match an explicit product and version against loaded advisory records."""
        if not product or not version or not self._records:
            return []

        parsed_ver = parse_version_tuple(version)
        if parsed_ver is None:
            return []

        target_product = product.strip().lower()
        matches: list[AdvisoryMatch] = []

        for rec in self._records:
            if rec.product.strip().lower() != target_product:
                continue

            if rec.affected_versions:
                parsed_exact = [parse_version_tuple(v) for v in rec.affected_versions]
                if parsed_ver in parsed_exact:
                    matches.append(AdvisoryMatch(record=rec, matched_version=version))
                continue

            min_v = parse_version_tuple(rec.affected_min_inclusive) if rec.affected_min_inclusive else None
            max_v = parse_version_tuple(rec.affected_max_exclusive) if rec.affected_max_exclusive else None

            if min_v is None and max_v is None:
                continue
            if min_v is not None and parsed_ver < min_v:
                continue
            if max_v is not None and parsed_ver >= max_v:
                continue

            matches.append(AdvisoryMatch(record=rec, matched_version=version))

        return matches
