"""NEXSHIELD Vulnerability Intelligence & Findings Engine (Phase 4)."""

from app.analyzer.catalog import AdvisoryCatalog, AdvisoryMatch, AdvisoryRecord, parse_version_tuple
from app.analyzer.engine import AnalysisEngine
from app.analyzer.models import (
    CONFIDENCE_LEVELS,
    FINDING_CATEGORIES,
    SEVERITIES,
    VERIFICATION_STATUSES,
    AnalysisResult,
    Finding,
)
from app.analyzer.service_intelligence import ExtractedFingerprint, extract_fingerprint, sanitize_evidence

__all__ = [
    "AdvisoryCatalog",
    "AdvisoryMatch",
    "AdvisoryRecord",
    "AnalysisEngine",
    "AnalysisResult",
    "CONFIDENCE_LEVELS",
    "ExtractedFingerprint",
    "FINDING_CATEGORIES",
    "Finding",
    "SEVERITIES",
    "VERIFICATION_STATUSES",
    "extract_fingerprint",
    "parse_version_tuple",
    "sanitize_evidence",
]
