"""Core scanning, version comparison, matching, and diff engine."""

from patchmon.engine.diff import DiffSummary, apply_scan_diff
from patchmon.engine.orchestrator import ScanOrchestrator
from patchmon.engine.version_cmp import compare_versions, is_version_less_than

__all__ = [
    "DiffSummary",
    "ScanOrchestrator",
    "apply_scan_diff",
    "compare_versions",
    "is_version_less_than",
]
