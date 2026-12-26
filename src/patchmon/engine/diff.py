"""Diff engine comparing current scan findings against previous completed scan."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from patchmon.models import FindingItem, PatchStatus


@dataclass
class DiffSummary:
    is_baseline: bool = False
    new_findings: list[FindingItem] = field(default_factory=list)
    patch_released_findings: list[FindingItem] = field(default_factory=list)
    resolved_fingerprints: list[dict[str, Any]] = field(default_factory=list)
    unchanged_count: int = 0


def apply_scan_diff(
    current_findings: list[FindingItem],
    previous_by_fingerprint: dict[str, dict[str, Any]],
    now_iso: str,
    has_previous_scan: bool,
) -> DiffSummary:
    """Annotate findings with `is_new_in_scan`, `first_seen_at`, and `prev_patch_status`."""
    summary = DiffSummary(is_baseline=not has_previous_scan)
    seen_current: set[str] = set()

    unpatched_states = {
        PatchStatus.UNPATCHED.value,
        PatchStatus.UNDER_INVESTIGATION.value,
        PatchStatus.PATCHED_UPSTREAM_ONLY.value,
    }

    for f in current_findings:
        fp = f.fingerprint or f.compute_fingerprint()
        seen_current.add(fp)
        prev = previous_by_fingerprint.get(fp)
        if prev is None:
            f.is_new_in_scan = True
            f.first_seen_at = now_iso
            summary.new_findings.append(f)
        else:
            f.is_new_in_scan = False
            f.first_seen_at = str(prev.get("first_seen_at") or now_iso)
            prev_status = str(prev.get("patch_status") or "")
            if prev_status != f.patch_status.value:
                f.prev_patch_status = prev_status
                if prev_status in unpatched_states and f.patch_status == PatchStatus.PATCHED_AVAILABLE:
                    summary.patch_released_findings.append(f)
            else:
                summary.unchanged_count += 1

    for fp, prev_row in previous_by_fingerprint.items():
        if fp not in seen_current:
            summary.resolved_fingerprints.append(prev_row)

    return summary
