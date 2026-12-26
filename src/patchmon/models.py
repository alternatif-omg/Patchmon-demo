"""Domain models for patchmon."""

from __future__ import annotations

import hashlib
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.UNKNOWN: 0,
        }[self]


class PatchStatus(str, Enum):
    PATCHED_AVAILABLE = "patched_available"
    PATCHED_UPSTREAM_ONLY = "patched_upstream_only"
    UNPATCHED = "unpatched"
    UNDER_INVESTIGATION = "under_investigation"
    WONT_FIX = "wont_fix"
    EOL_NO_PATCH = "eol_no_patch"


class PackageCategory(str, Enum):
    OS = "os"
    RUNTIME = "runtime"
    LANG_PKG = "lang_pkg"
    DOCKER_IMAGE = "docker_image"


class HostSnapshot(BaseModel):
    hostname: str
    os_name: str
    os_id: str
    os_version: str
    os_codename: Optional[str] = None
    arch: str
    kernel_running: str
    kernel_latest_installed: Optional[str] = None
    kernel_reboot_pending: bool = False
    installed_kernels: list[str] = Field(default_factory=list)
    inactive_kernels: list[str] = Field(default_factory=list)
    loaded_modules: list[str] = Field(default_factory=list)
    reboot_required: bool = False
    reboot_required_since: Optional[str] = None
    reboot_days_pending: int = 0
    reboot_packages: list[str] = Field(default_factory=list)
    uptime_seconds: Optional[int] = None


class PackageItem(BaseModel):
    id: Optional[int] = None
    category: PackageCategory
    ecosystem: str
    name: str
    source_name: Optional[str] = None
    installed_version: str
    candidate_version: Optional[str] = None
    is_upgradable: bool = False
    is_security_update: bool = False
    location_path: str = ""
    extra: dict[str, Any] = Field(default_factory=dict)


class AuthoritativeLink(BaseModel):
    label: str
    type: str
    url: str


class VulnerabilityInfo(BaseModel):
    vuln_id: str
    aliases: list[str] = Field(default_factory=list)
    summary: Optional[str] = None
    description: Optional[str] = None
    severity: Severity = Severity.UNKNOWN
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    cvss_vector: Optional[str] = None
    cwe_ids: list[str] = Field(default_factory=list)
    is_kev: bool = False
    kev_date_added: Optional[str] = None
    kev_due_date: Optional[str] = None
    kev_required_action: Optional[str] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    published_at: Optional[str] = None
    modified_at: Optional[str] = None
    nvd_url: Optional[str] = None
    cve_org_url: Optional[str] = None
    osv_url: Optional[str] = None
    references: list[AuthoritativeLink] = Field(default_factory=list)
    enriched_at: str = ""


class FindingItem(BaseModel):
    package: PackageItem
    vulnerability: VulnerabilityInfo
    patch_status: PatchStatus
    fixed_version: Optional[str] = None
    data_source: str
    vendor_advisory_id: Optional[str] = None
    vendor_url: Optional[str] = None
    vendor_status_raw: Optional[str] = None
    vendor_status_note: Optional[str] = None
    vendor_priority: Optional[str] = None
    remediation_cmd: Optional[str] = None
    fingerprint: str = ""
    first_seen_at: str = ""
    is_new_in_scan: bool = False
    prev_patch_status: Optional[str] = None

    def compute_fingerprint(self) -> str:
        parts = [
            self.package.ecosystem,
            self.package.name,
            self.vulnerability.vuln_id,
            self.package.location_path,
        ]
        if self.package.category == PackageCategory.LANG_PKG:
            parts.append(self.package.installed_version)
        raw = "|".join(parts)
        self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return self.fingerprint


class EolRecord(BaseModel):
    product_type: str
    product_slug: str
    display_name: str
    installed_version: str
    cycle: str
    latest_in_cycle: Optional[str] = None
    eol_date: Optional[str] = None
    extended_eol_date: Optional[str] = None
    is_eol: bool = False
    days_to_eol: Optional[int] = None
    eol_status: str = "supported"
    reference_url: str


class FeedSyncResult(BaseModel):
    feed_name: str
    source_url: str
    etag: Optional[str] = None
    last_modified: Optional[str] = None
    last_synced_at: Optional[str] = None
    last_status: str
    records_count: int = 0
    error_message: Optional[str] = None
