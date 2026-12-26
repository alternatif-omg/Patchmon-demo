"""Structured SQLite data access layer for patchmon."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from patchmon.models import (
    EolRecord,
    FeedSyncResult,
    FindingItem,
    HostSnapshot,
    PackageItem,
    PatchStatus,
    Severity,
    VulnerabilityInfo,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PatchmonRepository:
    """Repository providing atomic persistence and query methods over SQLite."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    # ------------------------------------------------------------------
    # Users & Sessions
    # ------------------------------------------------------------------
    def create_user(
        self,
        username: str,
        password_hash: str,
        role: str = "admin",
        email: str = "",
    ) -> int:
        cur = self.conn.execute(
            "INSERT INTO users(username, password_hash, role, email) VALUES (?, ?, ?, ?)",
            (username, password_hash, role, (email or "").strip().lower()),
        )
        return int(cur.lastrowid)

    def get_user_by_username(self, username: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM users WHERE username = ? AND is_active = 1", (username,)
        ).fetchone()
        return dict(row) if row else None

    def get_user_by_email(self, email: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM users WHERE lower(email) = ? AND is_active = 1",
            ((email or "").strip().lower(),),
        ).fetchone()
        return dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, username, email, role, is_active, created_at, last_login_at FROM users ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def create_invitation(
        self,
        email: str,
        role: str,
        token_hash: str,
        expires_at: str,
        created_by: Optional[int] = None,
    ) -> int:
        cur = self.conn.execute(
            """
            INSERT INTO user_invitations(email, role, token_hash, expires_at, created_by)
            VALUES (?, ?, ?, ?, ?)
            """,
            ((email or "").strip().lower(), role, token_hash, expires_at, created_by),
        )
        return int(cur.lastrowid)

    def get_pending_invitation(self, token_hash: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            """
            SELECT * FROM user_invitations
            WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
            """,
            (token_hash, utc_now_iso()),
        ).fetchone()
        return dict(row) if row else None

    def consume_invitation(self, invite_id: int, user_id: int) -> None:
        self.conn.execute(
            "UPDATE user_invitations SET used_at = ? WHERE id = ?",
            (utc_now_iso(), invite_id),
        )
        self.conn.execute("UPDATE users SET is_active = 1 WHERE id = ?", (user_id,))

    def list_invitations(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, email, role, expires_at, used_at, created_at FROM user_invitations ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def revoke_invitation(self, invite_id: int) -> None:
        self.conn.execute("DELETE FROM user_invitations WHERE id = ?", (invite_id,))

    def get_user_by_id(self, user_id: int) -> Optional[dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None

    def user_exists(self, username: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        return row is not None

    def update_user_password(self, user_id: int, password_hash: str) -> None:
        self.conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (password_hash, user_id),
        )

    def touch_user_login(self, user_id: int) -> None:
        self.conn.execute(
            "UPDATE users SET last_login_at = ? WHERE id = ?",
            (utc_now_iso(), user_id),
        )

    def create_session(
        self, token_hash: str, user_id: int, csrf_token: str, expires_at: str, client_ip: str = ""
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at, client_ip)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (token_hash, user_id, csrf_token, utc_now_iso(), expires_at, client_ip),
        )

    def get_session(self, token_hash: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            """
            SELECT s.*, u.username, u.role, u.email
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND u.is_active = 1 AND s.expires_at > ?
            """,
            (token_hash, utc_now_iso()),
        ).fetchone()
        return dict(row) if row else None

    def delete_session(self, token_hash: str) -> None:
        self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def cleanup_expired_sessions(self) -> None:
        self.conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (utc_now_iso(),))

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------
    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self.conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        return json.loads(row["value_json"])

    def set_setting(self, key: str, value: Any) -> None:
        self.conn.execute(
            """
            INSERT INTO settings(key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (key, json.dumps(value), utc_now_iso()),
        )

    # ------------------------------------------------------------------
    # Scans & Host Snapshots
    # ------------------------------------------------------------------
    def has_running_scan(self) -> Optional[int]:
        row = self.conn.execute(
            "SELECT id FROM scans WHERE status = 'running' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return int(row["id"]) if row else None

    def create_scan(self, trigger_type: str, started_at: Optional[str] = None) -> int:
        cur = self.conn.execute(
            "INSERT INTO scans(trigger_type, status, started_at) VALUES (?, 'running', ?)",
            (trigger_type, started_at or utc_now_iso()),
        )
        return int(cur.lastrowid)

    def fail_scan(self, scan_id: int, error_message: str, duration_ms: int = 0) -> None:
        self.conn.execute(
            """
            UPDATE scans
            SET status = 'failed', finished_at = ?, duration_ms = ?, error_message = ?
            WHERE id = ?
            """,
            (utc_now_iso(), duration_ms, error_message[:2000], scan_id),
        )

    def get_last_reboot_since(self) -> Optional[str]:
        row = self.conn.execute(
            """
            SELECT hs.reboot_required, hs.reboot_required_since
            FROM host_snapshots hs
            JOIN scans s ON s.id = hs.scan_id
            WHERE s.status = 'completed'
            ORDER BY s.id DESC LIMIT 1
            """
        ).fetchone()
        if row and row["reboot_required"] and row["reboot_required_since"]:
            return str(row["reboot_required_since"])
        return None

    def save_scan_results(
        self,
        scan_id: int,
        snapshot: HostSnapshot,
        packages: list[PackageItem],
        findings: list[FindingItem],
        eol_records: list[EolRecord],
        duration_ms: int,
        topology: Optional[dict[str, Any]] = None,
    ) -> dict[str, int]:
        """Atomically persist all scan artifacts and update summary counts."""
        now_iso = utc_now_iso()
        self.conn.execute("BEGIN")
        try:
            self.conn.execute(
                """
                INSERT INTO host_snapshots(
                    scan_id, hostname, os_name, os_id, os_version, os_codename, arch,
                    kernel_running, kernel_latest_installed, kernel_reboot_pending,
                    inactive_kernels_json, loaded_modules_json, reboot_required, reboot_required_since,
                    reboot_days_pending, reboot_packages_json, uptime_seconds
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    snapshot.hostname,
                    snapshot.os_name,
                    snapshot.os_id,
                    snapshot.os_version,
                    snapshot.os_codename,
                    snapshot.arch,
                    snapshot.kernel_running,
                    snapshot.kernel_latest_installed,
                    int(snapshot.kernel_reboot_pending),
                    json.dumps(snapshot.inactive_kernels),
                    json.dumps(snapshot.loaded_modules),
                    int(snapshot.reboot_required),
                    snapshot.reboot_required_since,
                    snapshot.reboot_days_pending,
                    json.dumps(snapshot.reboot_packages),
                    snapshot.uptime_seconds,
                ),
            )

            pkg_id_map: dict[tuple[str, str, str, str], int] = {}
            for pkg in packages:
                cur = self.conn.execute(
                    """
                    INSERT INTO packages(
                        scan_id, category, ecosystem, name, source_name,
                        installed_version, candidate_version, is_upgradable,
                        is_security_update, location_path, app_name, component_role, extra_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        pkg.category.value,
                        pkg.ecosystem,
                        pkg.name,
                        pkg.source_name,
                        pkg.installed_version,
                        pkg.candidate_version,
                        int(pkg.is_upgradable),
                        int(pkg.is_security_update),
                        pkg.location_path,
                        str(pkg.extra.get("app_name") or ""),
                        str(pkg.extra.get("component_role") or ""),
                        json.dumps(pkg.extra) if pkg.extra else None,
                    ),
                )
                pkg.id = int(cur.lastrowid)
                pkg_id_map[(pkg.category.value, pkg.ecosystem, pkg.name, pkg.location_path)] = pkg.id

            if topology is not None:
                self.conn.execute(
                    """
                    INSERT INTO scan_topologies(scan_id, topology_json)
                    VALUES (?, ?)
                    ON CONFLICT(scan_id) DO UPDATE SET topology_json = excluded.topology_json
                    """,
                    (scan_id, json.dumps(topology)),
                )

            seen_vulns: set[str] = set()
            for f in findings:
                v = f.vulnerability
                if v.vuln_id not in seen_vulns:
                    self.upsert_vulnerability(v)
                    seen_vulns.add(v.vuln_id)

                pkg_id = f.package.id or pkg_id_map.get(
                    (f.package.category.value, f.package.ecosystem, f.package.name, f.package.location_path)
                )
                if not pkg_id:
                    continue
                if not f.fingerprint:
                    f.compute_fingerprint()
                self.conn.execute(
                    """
                    INSERT INTO findings(
                        scan_id, package_id, vuln_id, fingerprint,
                        patch_status, fixed_version, data_source, vendor_advisory_id,
                        vendor_url, vendor_status_raw, vendor_status_note, vendor_priority,
                        remediation_cmd, first_seen_at, is_new_in_scan, prev_patch_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        pkg_id,
                        v.vuln_id,
                        f.fingerprint,
                        f.patch_status.value,
                        f.fixed_version,
                        f.data_source,
                        f.vendor_advisory_id,
                        f.vendor_url,
                        f.vendor_status_raw,
                        f.vendor_status_note,
                        f.vendor_priority,
                        f.remediation_cmd,
                        f.first_seen_at or now_iso,
                        int(f.is_new_in_scan),
                        f.prev_patch_status,
                    ),
                )

            for eol in eol_records:
                self.conn.execute(
                    """
                    INSERT INTO eol_records(
                        scan_id, product_type, product_slug, display_name,
                        installed_version, cycle, latest_in_cycle, eol_date,
                        extended_eol_date, is_eol, days_to_eol, eol_status, reference_url
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        eol.product_type,
                        eol.product_slug,
                        eol.display_name,
                        eol.installed_version,
                        eol.cycle,
                        eol.latest_in_cycle,
                        eol.eol_date,
                        eol.extended_eol_date,
                        int(eol.is_eol),
                        eol.days_to_eol,
                        eol.eol_status,
                        eol.reference_url,
                    ),
                )

            counts = {
                "total_packages": len(packages),
                "upgradable_packages": sum(1 for p in packages if p.is_upgradable),
                "cnt_critical": sum(1 for f in findings if f.vulnerability.severity == Severity.CRITICAL),
                "cnt_high": sum(1 for f in findings if f.vulnerability.severity == Severity.HIGH),
                "cnt_medium": sum(1 for f in findings if f.vulnerability.severity == Severity.MEDIUM),
                "cnt_low": sum(1 for f in findings if f.vulnerability.severity == Severity.LOW),
                "cnt_unknown": sum(1 for f in findings if f.vulnerability.severity == Severity.UNKNOWN),
                "cnt_unpatched": sum(
                    1
                    for f in findings
                    if re.fullmatch(r"CVE-\d{4}-\d{4,}", f.vulnerability.vuln_id, re.IGNORECASE)
                    and f.patch_status in (PatchStatus.UNPATCHED, PatchStatus.EOL_NO_PATCH)
                ),
                "cnt_kev": sum(1 for f in findings if f.vulnerability.is_kev),
                "cnt_eol": sum(1 for e in eol_records if e.is_eol),
                "cnt_new_findings": sum(1 for f in findings if f.is_new_in_scan),
                "reboot_required": int(snapshot.reboot_required),
            }

            self.conn.execute(
                """
                UPDATE scans
                SET status = 'completed',
                    finished_at = ?,
                    duration_ms = ?,
                    total_packages = ?,
                    upgradable_packages = ?,
                    cnt_critical = ?,
                    cnt_high = ?,
                    cnt_medium = ?,
                    cnt_low = ?,
                    cnt_unknown = ?,
                    cnt_unpatched = ?,
                    cnt_kev = ?,
                    cnt_eol = ?,
                    cnt_new_findings = ?,
                    reboot_required = ?
                WHERE id = ?
                """,
                (
                    now_iso,
                    duration_ms,
                    counts["total_packages"],
                    counts["upgradable_packages"],
                    counts["cnt_critical"],
                    counts["cnt_high"],
                    counts["cnt_medium"],
                    counts["cnt_low"],
                    counts["cnt_unknown"],
                    counts["cnt_unpatched"],
                    counts["cnt_kev"],
                    counts["cnt_eol"],
                    counts["cnt_new_findings"],
                    counts["reboot_required"],
                    scan_id,
                ),
            )
            self.conn.execute("COMMIT")
            return counts
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def upsert_vulnerability(self, v: VulnerabilityInfo) -> None:
        self.conn.execute(
            """
            INSERT INTO vulnerabilities(
                vuln_id, aliases_json, summary, description, severity,
                cvss_score, cvss_version, cvss_vector, cwe_ids_json,
                is_kev, kev_date_added, kev_due_date, kev_required_action,
                epss_score, epss_percentile, published_at, modified_at,
                nvd_url, cve_org_url, osv_url, references_json, enriched_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(vuln_id) DO UPDATE SET
                aliases_json = COALESCE(excluded.aliases_json, vulnerabilities.aliases_json),
                summary = COALESCE(excluded.summary, vulnerabilities.summary),
                description = COALESCE(excluded.description, vulnerabilities.description),
                severity = CASE
                    WHEN excluded.severity != 'UNKNOWN' THEN excluded.severity
                    ELSE vulnerabilities.severity
                END,
                cvss_score = COALESCE(excluded.cvss_score, vulnerabilities.cvss_score),
                cvss_version = COALESCE(excluded.cvss_version, vulnerabilities.cvss_version),
                cvss_vector = COALESCE(excluded.cvss_vector, vulnerabilities.cvss_vector),
                cwe_ids_json = COALESCE(excluded.cwe_ids_json, vulnerabilities.cwe_ids_json),
                is_kev = MAX(vulnerabilities.is_kev, excluded.is_kev),
                kev_date_added = COALESCE(excluded.kev_date_added, vulnerabilities.kev_date_added),
                kev_due_date = COALESCE(excluded.kev_due_date, vulnerabilities.kev_due_date),
                kev_required_action = COALESCE(excluded.kev_required_action, vulnerabilities.kev_required_action),
                epss_score = COALESCE(excluded.epss_score, vulnerabilities.epss_score),
                epss_percentile = COALESCE(excluded.epss_percentile, vulnerabilities.epss_percentile),
                published_at = COALESCE(excluded.published_at, vulnerabilities.published_at),
                modified_at = COALESCE(excluded.modified_at, vulnerabilities.modified_at),
                nvd_url = COALESCE(excluded.nvd_url, vulnerabilities.nvd_url),
                cve_org_url = COALESCE(excluded.cve_org_url, vulnerabilities.cve_org_url),
                osv_url = COALESCE(excluded.osv_url, vulnerabilities.osv_url),
                references_json = COALESCE(excluded.references_json, vulnerabilities.references_json),
                enriched_at = excluded.enriched_at
            """,
            (
                v.vuln_id,
                json.dumps(v.aliases),
                v.summary,
                v.description,
                v.severity.value,
                v.cvss_score,
                v.cvss_version,
                v.cvss_vector,
                json.dumps(v.cwe_ids),
                int(v.is_kev),
                v.kev_date_added,
                v.kev_due_date,
                v.kev_required_action,
                v.epss_score,
                v.epss_percentile,
                v.published_at,
                v.modified_at,
                v.nvd_url,
                v.cve_org_url,
                v.osv_url,
                json.dumps([r.model_dump() for r in v.references]),
                v.enriched_at or utc_now_iso(),
            ),
        )

    def get_scan(self, scan_id: int) -> Optional[dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def get_latest_completed_scan(self) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM scans WHERE status = 'completed' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return dict(row) if row else None

    def get_previous_completed_scan(self, scan_id: int) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM scans WHERE status = 'completed' AND id < ? ORDER BY id DESC LIMIT 1",
            (scan_id,),
        ).fetchone()
        return dict(row) if row else None

    def list_scans(self, limit: int = 30, offset: int = 0) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_host_snapshot(self, scan_id: int) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM host_snapshots WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["reboot_packages"] = json.loads(d.get("reboot_packages_json") or "[]")
        d["inactive_kernels"] = json.loads(d.get("inactive_kernels_json") or "[]")
        d["loaded_modules"] = json.loads(d.get("loaded_modules_json") or "[]")
        return d

    def get_trends(self, days: int = 30) -> list[dict[str, Any]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = self.conn.execute(
            """
            SELECT id, started_at, total_packages, upgradable_packages,
                   cnt_critical, cnt_high, cnt_medium, cnt_low,
                   cnt_unpatched, cnt_kev, cnt_eol, cnt_new_findings
            FROM scans
            WHERE status = 'completed' AND started_at >= ?
            ORDER BY id ASC
            """,
            (cutoff,),
        ).fetchall()
        return [dict(r) for r in rows]

    def prune_previous_scans(self, keep_scan_id: int) -> int:
        """Delete older completed local scans so local DB only retains the latest state."""
        old_ids = [
            int(r["id"])
            for r in self.conn.execute(
                "SELECT id FROM scans WHERE status = 'completed' AND id < ?", (keep_scan_id,)
            ).fetchall()
        ]
        if not old_ids:
            return 0
        placeholders = ",".join("?" for _ in old_ids)
        self.conn.execute(f"DELETE FROM scans WHERE id IN ({placeholders})", old_ids)
        return len(old_ids)

    def purge_old_scan_details(self, retention_days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_ids = [
            r["id"]
            for r in self.conn.execute(
                "SELECT id FROM scans WHERE started_at < ? AND status = 'completed'", (cutoff,)
            ).fetchall()
        ]
        if not old_ids:
            return 0
        placeholders = ",".join("?" for _ in old_ids)
        self.conn.execute(f"DELETE FROM packages WHERE scan_id IN ({placeholders})", old_ids)
        self.conn.execute(f"DELETE FROM findings WHERE scan_id IN ({placeholders})", old_ids)
        self.conn.execute(f"DELETE FROM eol_records WHERE scan_id IN ({placeholders})", old_ids)
        return len(old_ids)

    # ------------------------------------------------------------------
    # Findings & Triage
    # ------------------------------------------------------------------
    def get_scan_topology(self, scan_id: int) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT topology_json FROM scan_topologies WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row["topology_json"])
        except Exception:
            return None

    def get_findings_for_diff(self, scan_id: int) -> dict[str, dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT f.fingerprint, f.patch_status, f.first_seen_at, f.vuln_id,
                   f.fixed_version, p.name AS package_name, p.ecosystem, v.severity, v.is_kev
            FROM findings f
            JOIN packages p ON p.id = f.package_id
            JOIN vulnerabilities v ON v.vuln_id = f.vuln_id
            WHERE f.scan_id = ?
            """,
            (scan_id,),
        ).fetchall()
        return {str(r["fingerprint"]): dict(r) for r in rows}

    def query_findings(
        self,
        scan_id: int,
        severity: Optional[str] = None,
        patch_status: Optional[str] = None,
        is_kev: Optional[bool] = None,
        is_new_only: Optional[bool] = None,
        ecosystem: Optional[str] = None,
        category: Optional[str] = None,
        app_name: Optional[str] = None,
        data_source: Optional[str] = None,
        triage_status: Optional[str] = None,
        include_triaged: bool = True,
        q: Optional[str] = None,
        sort: str = "severity_desc",
        page: int = 1,
        per_page: int = 50,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ["f.scan_id = ?"]
        params: list[Any] = [scan_id]

        if severity:
            where.append("v.severity = ?")
            params.append(severity.upper())
        if patch_status:
            if patch_status == "unpatched_group":
                where.append("f.patch_status IN ('unpatched', 'under_investigation', 'eol_no_patch')")
            elif patch_status == "patched_group":
                where.append("f.patch_status IN ('patched_available', 'patched_upstream_only')")
            else:
                where.append("f.patch_status = ?")
                params.append(patch_status)
        if is_kev:
            where.append("v.is_kev = 1")
        if is_new_only:
            where.append("f.is_new_in_scan = 1")
        if ecosystem:
            where.append("p.ecosystem LIKE ?")
            params.append(f"{ecosystem}%")
        if category:
            where.append("p.category = ?")
            params.append(category)
        if app_name:
            where.append("p.app_name = ?")
            params.append(app_name)
        if data_source:
            where.append("f.data_source = ?")
            params.append(data_source)
        if triage_status:
            where.append("COALESCE(ft.status, 'open') = ?")
            params.append(triage_status)
        elif not include_triaged:
            where.append("COALESCE(ft.status, 'open') = 'open'")

        if q:
            like = f"%{q.strip()}%"
            where.append(
                "(f.vuln_id LIKE ? OR p.name LIKE ? OR COALESCE(p.source_name, '') LIKE ? OR COALESCE(f.vendor_advisory_id, '') LIKE ?)"
            )
            params.extend([like, like, like, like])

        where_sql = " AND ".join(where)
        order_map = {
            "severity_desc": (
                "CASE v.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC, "
                "v.is_kev DESC, CASE f.patch_status WHEN 'unpatched' THEN 1 WHEN 'eol_no_patch' THEN 2 ELSE 3 END ASC, "
                "COALESCE(v.cvss_score, 0) DESC, p.name ASC"
            ),
            "cvss_desc": "COALESCE(v.cvss_score, 0) DESC, p.name ASC",
            "epss_desc": "COALESCE(v.epss_score, 0) DESC, p.name ASC",
            "package_asc": "p.name ASC, f.vuln_id ASC",
            "newest": "f.is_new_in_scan DESC, f.first_seen_at DESC",
        }
        order_sql = order_map.get(sort, order_map["severity_desc"])

        total_row = self.conn.execute(
            f"""
            SELECT COUNT(*) AS cnt
            FROM findings f
            JOIN packages p ON p.id = f.package_id
            JOIN vulnerabilities v ON v.vuln_id = f.vuln_id
            LEFT JOIN finding_triages ft ON ft.fingerprint = f.fingerprint
            WHERE {where_sql}
            """,
            params,
        ).fetchone()
        total = int(total_row["cnt"]) if total_row else 0

        offset = max(page - 1, 0) * per_page
        rows = self.conn.execute(
            f"""
            SELECT f.*,
                   p.category, p.ecosystem, p.name AS package_name, p.source_name,
                   p.installed_version, p.candidate_version, p.is_upgradable, p.location_path,
                   p.app_name, p.component_role, p.extra_json AS package_extra_json,
                   v.aliases_json, v.summary, v.description, v.severity,
                   v.cvss_score, v.cvss_version, v.cvss_vector, v.cwe_ids_json,
                   v.is_kev, v.kev_date_added, v.kev_due_date, v.kev_required_action,
                   v.epss_score, v.epss_percentile, v.nvd_url, v.cve_org_url, v.osv_url,
                   v.references_json,
                   COALESCE(ft.status, 'open') AS triage_status,
                   ft.note AS triage_note,
                   ft.expires_at AS triage_expires_at
            FROM findings f
            JOIN packages p ON p.id = f.package_id
            JOIN vulnerabilities v ON v.vuln_id = f.vuln_id
            LEFT JOIN finding_triages ft ON ft.fingerprint = f.fingerprint
            WHERE {where_sql}
            ORDER BY {order_sql}
            LIMIT ? OFFSET ?
            """,
            [*params, per_page, offset],
        ).fetchall()

        results = [self._hydrate_finding_row(dict(r)) for r in rows]
        return results, total

    def get_finding_detail(self, finding_id: int) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            """
            SELECT f.*,
                   p.category, p.ecosystem, p.name AS package_name, p.source_name,
                   p.installed_version, p.candidate_version, p.is_upgradable, p.location_path,
                   p.app_name, p.component_role, p.extra_json AS package_extra_json,
                   v.aliases_json, v.summary, v.description, v.severity,
                   v.cvss_score, v.cvss_version, v.cvss_vector, v.cwe_ids_json,
                   v.is_kev, v.kev_date_added, v.kev_due_date, v.kev_required_action,
                   v.epss_score, v.epss_percentile, v.nvd_url, v.cve_org_url, v.osv_url,
                   v.references_json,
                   COALESCE(ft.status, 'open') AS triage_status,
                   ft.note AS triage_note,
                   ft.expires_at AS triage_expires_at
            FROM findings f
            JOIN packages p ON p.id = f.package_id
            JOIN vulnerabilities v ON v.vuln_id = f.vuln_id
            LEFT JOIN finding_triages ft ON ft.fingerprint = f.fingerprint
            WHERE f.id = ?
            """,
            (finding_id,),
        ).fetchone()
        return self._hydrate_finding_row(dict(row)) if row else None

    @staticmethod
    def _hydrate_finding_row(d: dict[str, Any]) -> dict[str, Any]:
        d["aliases"] = json.loads(d.pop("aliases_json", None) or "[]")
        d["cwe_ids"] = json.loads(d.pop("cwe_ids_json", None) or "[]")
        d["references"] = json.loads(d.pop("references_json", None) or "[]")
        pkg_extra_raw = d.pop("package_extra_json", None)
        try:
            pkg_extra = json.loads(pkg_extra_raw) if pkg_extra_raw else {}
        except Exception:
            pkg_extra = {}
        d["is_dev"] = bool(pkg_extra.get("is_dev", False)) if isinstance(pkg_extra, dict) else False

        links: list[dict[str, str]] = []
        seen_urls: set[str] = set()
        if d.get("vendor_url"):
            links.append({"label": "Tracker Resmi Vendor", "type": "vendor_tracker", "url": d["vendor_url"]})
            seen_urls.add(d["vendor_url"])
        elif d.get("osv_url"):
            links.append({"label": "OSV.dev", "type": "osv", "url": d["osv_url"]})
            seen_urls.add(d["osv_url"])
        d["authoritative_links"] = links
        return d

    def upsert_triage(
        self,
        fingerprint: str,
        status: str,
        note: Optional[str],
        expires_at: Optional[str],
        user_id: Optional[int],
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO finding_triages(fingerprint, status, note, expires_at, updated_by, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(fingerprint) DO UPDATE SET
                status = excluded.status,
                note = excluded.note,
                expires_at = excluded.expires_at,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at
            """,
            (fingerprint, status, note, expires_at, user_id, utc_now_iso()),
        )

    # ------------------------------------------------------------------
    # Inventory & EOL
    # ------------------------------------------------------------------
    def list_packages(
        self,
        scan_id: int,
        category: Optional[str] = None,
        ecosystem: Optional[str] = None,
        upgradable_only: bool = False,
        q: Optional[str] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ["scan_id = ?"]
        params: list[Any] = [scan_id]
        if category:
            where.append("category = ?")
            params.append(category)
        if ecosystem:
            where.append("ecosystem LIKE ?")
            params.append(f"{ecosystem}%")
        if upgradable_only:
            where.append("is_upgradable = 1")
        if q:
            where.append("(name LIKE ? OR COALESCE(source_name, '') LIKE ? OR location_path LIKE ?)")
            like = f"%{q.strip()}%"
            params.extend([like, like, like])
        where_sql = " AND ".join(where)
        total_row = self.conn.execute(f"SELECT COUNT(*) AS cnt FROM packages WHERE {where_sql}", params).fetchone()
        total = int(total_row["cnt"]) if total_row else 0
        rows = self.conn.execute(
            f"""
            SELECT * FROM packages WHERE {where_sql}
            ORDER BY is_upgradable DESC, is_security_update DESC, name ASC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["extra"] = json.loads(d.pop("extra_json", None) or "{}")
            results.append(d)
        return results, total

    def list_up_to_date_packages(self, scan_id: int, limit: int = 500) -> list[dict[str, Any]]:
        """Return installed packages on scan_id that have zero active CVE findings."""
        rows = self.conn.execute(
            """
            SELECT p.*
            FROM packages p
            WHERE p.scan_id = ?
              AND p.is_upgradable = 0
              AND NOT EXISTS (
                  SELECT 1 FROM findings f
                  WHERE f.scan_id = p.scan_id AND f.package_id = p.id
              )
            ORDER BY
                CASE p.category
                    WHEN 'runtime' THEN 0
                    WHEN 'lang_pkg' THEN 1
                    WHEN 'docker_image' THEN 2
                    ELSE 3
                END ASC,
                p.name ASC
            LIMIT ?
            """,
            (scan_id, limit),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["extra"] = json.loads(d.pop("extra_json", None) or "{}")
            out.append(d)
        return out

    def list_eol_records(self, scan_id: int) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM eol_records WHERE scan_id = ?
            ORDER BY is_eol DESC, COALESCE(days_to_eol, 99999) ASC
            """,
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Feed Sync State
    # ------------------------------------------------------------------
    def upsert_feed_sync_state(self, state: FeedSyncResult) -> None:
        self.conn.execute(
            """
            INSERT INTO feed_sync_state(
                feed_name, source_url, etag, last_modified, last_synced_at,
                last_status, records_count, error_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(feed_name) DO UPDATE SET
                source_url = excluded.source_url,
                etag = COALESCE(excluded.etag, feed_sync_state.etag),
                last_modified = COALESCE(excluded.last_modified, feed_sync_state.last_modified),
                last_synced_at = excluded.last_synced_at,
                last_status = excluded.last_status,
                records_count = CASE
                    WHEN excluded.records_count > 0 THEN excluded.records_count
                    ELSE feed_sync_state.records_count
                END,
                error_message = excluded.error_message
            """,
            (
                state.feed_name,
                state.source_url,
                state.etag,
                state.last_modified,
                state.last_synced_at or utc_now_iso(),
                state.last_status,
                state.records_count,
                state.error_message,
            ),
        )

    def get_feed_sync_state(self, feed_name: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM feed_sync_state WHERE feed_name = ?", (feed_name,)
        ).fetchone()
        return dict(row) if row else None

    def list_feed_sync_states(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM feed_sync_state ORDER BY feed_name ASC").fetchall()
        return [dict(r) for r in rows]

    def get_feed_health_summary(self) -> dict[str, Any]:
        feeds = [f for f in self.list_feed_sync_states() if str(f.get("feed_name") or "").lower() != "nvd"]
        ok_statuses = {"ok", "not_modified", "cached", "stale_cache"}
        ok_count = sum(1 for f in feeds if str(f.get("last_status") or "").lower() in ok_statuses)
        failed = [f for f in feeds if str(f.get("last_status") or "").lower() not in ok_statuses]
        return {
            "healthy": len(failed) == 0,
            "total": len(feeds),
            "ok_count": ok_count,
            "failed_count": len(failed),
            "feeds": feeds,
        }

    # ------------------------------------------------------------------
    # Alert History & Anti-Spam Queue
    # ------------------------------------------------------------------
    def count_sent_alerts_since(self, channel: str, since_iso: str) -> int:
        row = self.conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM alert_history
            WHERE channel = ? AND delivery_status = 'sent' AND sent_at >= ?
            """,
            (channel, since_iso),
        ).fetchone()
        return int(row["cnt"]) if row else 0

    def has_recent_alert_dedup(self, dedup_key: str, cooldown_days: int) -> bool:
        if cooldown_days <= 0:
            row = self.conn.execute(
                "SELECT 1 FROM alert_history WHERE dedup_key = ? AND delivery_status = 'sent' LIMIT 1",
                (dedup_key,),
            ).fetchone()
            return row is not None
        cutoff = (datetime.now(timezone.utc) - timedelta(days=cooldown_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        row = self.conn.execute(
            """
            SELECT 1 FROM alert_history
            WHERE dedup_key = ? AND delivery_status = 'sent' AND sent_at >= ?
            LIMIT 1
            """,
            (dedup_key, cutoff),
        ).fetchone()
        return row is not None

    def record_alert_history(
        self,
        scan_id: Optional[int],
        alert_type: str,
        dedup_key: str,
        channel: str,
        severity: Optional[str],
        subject: str,
        payload_summary: str,
        delivery_status: str,
        error_message: Optional[str] = None,
    ) -> int:
        cur = self.conn.execute(
            """
            INSERT INTO alert_history(
                scan_id, alert_type, dedup_key, channel, severity,
                subject, payload_summary, delivery_status, error_message, sent_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                alert_type,
                dedup_key,
                channel,
                severity,
                subject,
                payload_summary,
                delivery_status,
                error_message,
                utc_now_iso(),
            ),
        )
        return int(cur.lastrowid)

    def list_alert_history(self, limit: int = 50, channel: Optional[str] = None) -> list[dict[str, Any]]:
        if channel:
            rows = self.conn.execute(
                "SELECT * FROM alert_history WHERE channel = ? ORDER BY id DESC LIMIT ?",
                (channel, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM alert_history ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def enqueue_alert(
        self,
        scan_id: Optional[int],
        alert_type: str,
        dedup_key: str,
        severity: str,
        is_urgent_bypass: bool,
        item: dict[str, Any],
        deliver_after: str,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO alert_queue(
                scan_id, alert_type, dedup_key, severity, is_urgent_bypass,
                item_json, deliver_after, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
            ON CONFLICT(dedup_key) DO UPDATE SET
                scan_id = excluded.scan_id,
                severity = excluded.severity,
                is_urgent_bypass = MAX(alert_queue.is_urgent_bypass, excluded.is_urgent_bypass),
                item_json = excluded.item_json,
                deliver_after = MIN(alert_queue.deliver_after, excluded.deliver_after),
                status = 'pending'
            """,
            (
                scan_id,
                alert_type,
                dedup_key,
                severity,
                int(is_urgent_bypass),
                json.dumps(item),
                deliver_after,
            ),
        )

    def list_due_queued_alerts(self, now_iso: Optional[str] = None) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM alert_queue
            WHERE status = 'pending' AND deliver_after <= ?
            ORDER BY is_urgent_bypass DESC, id ASC
            """,
            (now_iso or utc_now_iso(),),
        ).fetchall()
        return [dict(r) for r in rows]

    def list_pending_alert_queue(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM alert_queue WHERE status = 'pending' ORDER BY deliver_after ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_queue_items_sent(self, ids: list[int]) -> None:
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        self.conn.execute(
            f"UPDATE alert_queue SET status = 'sent' WHERE id IN ({placeholders})",
            ids,
        )

    # ------------------------------------------------------------------
    # Multi-Server Hub Mode
    # ------------------------------------------------------------------
    def register_hub_agent(
        self,
        agent_id: str,
        display_name: str,
        token_hash: str,
        environment: str = "production",
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO hub_agents(agent_id, display_name, token_hash, environment, is_active)
            VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(agent_id) DO UPDATE SET
                display_name = excluded.display_name,
                token_hash = excluded.token_hash,
                environment = excluded.environment,
                is_active = 1
            """,
            (agent_id, display_name, token_hash, environment),
        )

    def upsert_local_hub_self(self, agent_id: str, display_name: str) -> None:
        """Ensure the primary Hub server itself is registered for local fleet visibility."""
        self.conn.execute(
            """
            INSERT INTO hub_agents(agent_id, display_name, token_hash, environment, is_active)
            VALUES (?, ?, '', 'hub', 1)
            ON CONFLICT(agent_id) DO UPDATE SET
                display_name = excluded.display_name,
                environment = 'hub',
                is_active = 1
            """,
            (agent_id, display_name),
        )

    def get_hub_agent_by_token_hash(self, token_hash: str) -> Optional[dict[str, Any]]:
        if not token_hash:
            return None
        row = self.conn.execute(
            "SELECT * FROM hub_agents WHERE token_hash = ? AND token_hash != '' AND is_active = 1",
            (token_hash,),
        ).fetchone()
        return dict(row) if row else None

    def create_hub_enrollment(
        self,
        token_hash: str,
        environment: str = "production",
        display_name: str = "",
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO hub_enrollments(token_hash, display_name, environment)
            VALUES (?, ?, ?)
            """,
            (token_hash, display_name.strip(), environment.strip() or "production"),
        )

    def list_pending_enrollments(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT id, display_name, environment, created_at
            FROM hub_enrollments
            WHERE used_at IS NULL
            ORDER BY id DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]

    def consume_hub_enrollment(
        self,
        token_hash: str,
        candidate_agent_id: str,
        hostname: str,
    ) -> Optional[dict[str, Any]]:
        """Consume a single-use enrollment token and auto-register the reporting agent."""
        now_iso = utc_now_iso()
        base = re.sub(r"[^A-Za-z0-9._-]+", "-", (candidate_agent_id or hostname or "server").strip()).strip("._-")
        if not base or not base[0].isalnum():
            base = f"srv-{base}" if base else "server"
        base = base[:56]

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            enr = self.conn.execute(
                "SELECT * FROM hub_enrollments WHERE token_hash = ? AND used_at IS NULL",
                (token_hash,),
            ).fetchone()
            if not enr:
                self.conn.execute("ROLLBACK")
                return None

            final_id = base
            suffix = 2
            while self.conn.execute("SELECT 1 FROM hub_agents WHERE agent_id = ?", (final_id,)).fetchone():
                final_id = f"{base}-{suffix}"
                suffix += 1

            disp = (enr["display_name"] or "").strip() or hostname.strip() or final_id
            env = (enr["environment"] or "production").strip() or "production"
            self.conn.execute(
                """
                INSERT INTO hub_agents(agent_id, display_name, token_hash, environment, is_active)
                VALUES (?, ?, ?, ?, 1)
                """,
                (final_id, disp, token_hash, env),
            )
            self.conn.execute(
                "UPDATE hub_enrollments SET used_agent_id = ?, used_at = ? WHERE id = ?",
                (final_id, now_iso, enr["id"]),
            )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

        return self.get_hub_agent(final_id)

    def get_hub_agent(self, agent_id: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM hub_agents WHERE agent_id = ?", (agent_id,)
        ).fetchone()
        return dict(row) if row else None

    def set_hub_agent_active(self, agent_id: str, is_active: bool) -> None:
        self.conn.execute(
            "UPDATE hub_agents SET is_active = ? WHERE agent_id = ?",
            (int(is_active), agent_id),
        )

    def delete_hub_agent(self, agent_id: str) -> None:
        self.conn.execute("DELETE FROM hub_agents WHERE agent_id = ?", (agent_id,))

    def queue_agent_action(self, agent_id: Optional[str], action: str) -> int:
        """Queue a pull command ('scan' or 'upgrade') for remote Hub agents."""
        now_iso = utc_now_iso()
        if agent_id:
            cur = self.conn.execute(
                "UPDATE hub_agents SET pending_action = ?, pending_action_at = ? WHERE agent_id = ? AND environment != 'hub' AND is_active = 1",
                (action, now_iso, agent_id),
            )
        else:
            cur = self.conn.execute(
                "UPDATE hub_agents SET pending_action = ?, pending_action_at = ? WHERE environment != 'hub' AND token_hash != '' AND is_active = 1",
                (action, now_iso),
            )
        return int(cur.rowcount or 0)

    def record_agent_heartbeat(
        self,
        agent_id: str,
        client_ip: str,
        agent_version: str = "",
        current_app_version: str = "",
    ) -> Optional[str]:
        """Update agent last_seen_at/version and pop any queued Hub -> Agent action."""
        now_iso = utc_now_iso()
        row = self.conn.execute(
            "SELECT pending_action FROM hub_agents WHERE agent_id = ?", (agent_id,)
        ).fetchone()
        pending = str(row["pending_action"] or "").strip() if row else ""
        if pending == "upgrade" and current_app_version and agent_version == current_app_version:
            pending = ""
        self.conn.execute(
            """
            UPDATE hub_agents
            SET last_seen_at = ?,
                last_ip = ?,
                agent_version = COALESCE(NULLIF(?, ''), agent_version),
                pending_action = CASE WHEN pending_action IN ('scan', 'upgrade') AND ? IN ('scan', '') THEN NULL ELSE pending_action END,
                pending_action_at = CASE WHEN pending_action IN ('scan', 'upgrade') AND ? IN ('scan', '') THEN NULL ELSE pending_action_at END
            WHERE agent_id = ?
            """,
            (now_iso, client_ip, agent_version.strip(), pending, pending, agent_id),
        )
        return pending or None

    def list_hub_fleet_overview(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT a.agent_id, a.display_name, a.environment, a.is_active,
                   a.last_seen_at, a.last_ip, a.created_at,
                   a.last_push_status, a.last_push_error,
                   a.agent_version, a.pending_action, a.pending_action_at,
                   s.id AS snapshot_id, s.received_at, s.scan_started_at,
                   s.hostname, s.os_name, s.os_version, s.arch, s.kernel_running,
                   s.reboot_required, s.reboot_days_pending,
                   s.total_packages, s.upgradable_packages,
                   s.cnt_critical, s.cnt_high, s.cnt_medium, s.cnt_low,
                   s.cnt_unpatched, s.cnt_kev, s.cnt_eol
            FROM hub_agents a
            LEFT JOIN hub_snapshots s ON s.id = (
                SELECT s2.id FROM hub_snapshots s2
                WHERE s2.agent_id = a.agent_id
                ORDER BY s2.id DESC LIMIT 1
            )
            ORDER BY
                CASE WHEN a.environment = 'hub' THEN 0 ELSE 1 END ASC,
                COALESCE(s.cnt_kev, 0) DESC,
                COALESCE(s.cnt_critical, 0) DESC,
                COALESCE(s.cnt_unpatched, 0) DESC,
                a.display_name ASC
            """
        ).fetchall()
        return [dict(r) for r in rows]

    def save_hub_snapshot(
        self,
        agent_id: str,
        client_ip: str,
        snapshot_payload: dict[str, Any],
    ) -> int:
        host = snapshot_payload.get("host") or {}
        scan = snapshot_payload.get("scan") or {}
        summary = snapshot_payload.get("summary") or {}
        findings = snapshot_payload.get("findings") or []
        now_iso = utc_now_iso()

        self.conn.execute("BEGIN")
        try:
            cur = self.conn.execute(
                """
                INSERT INTO hub_snapshots(
                    agent_id, received_at, scan_started_at, hostname,
                    os_name, os_version, arch, kernel_running,
                    reboot_required, reboot_days_pending,
                    total_packages, upgradable_packages,
                    cnt_critical, cnt_high, cnt_medium, cnt_low,
                    cnt_unpatched, cnt_kev, cnt_eol, snapshot_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    agent_id,
                    now_iso,
                    str(scan.get("started_at") or now_iso),
                    str(host.get("hostname") or agent_id),
                    str(host.get("os_name") or "Linux"),
                    str(host.get("os_version") or ""),
                    str(host.get("arch") or "x86_64"),
                    str(host.get("kernel_running") or ""),
                    int(bool(host.get("reboot_required", False))),
                    int(host.get("reboot_days_pending") or 0),
                    int(summary.get("total_packages", scan.get("total_packages", 0))),
                    int(summary.get("upgradable_packages", scan.get("upgradable_packages", 0))),
                    int(summary.get("critical", scan.get("cnt_critical", 0))),
                    int(summary.get("high", scan.get("cnt_high", 0))),
                    int(summary.get("medium", scan.get("cnt_medium", 0))),
                    int(summary.get("low", scan.get("cnt_low", 0))),
                    int(summary.get("unpatched", scan.get("cnt_unpatched", 0))),
                    int(summary.get("kev", scan.get("cnt_kev", 0))),
                    int(summary.get("eol", scan.get("cnt_eol", 0))),
                    json.dumps(snapshot_payload),
                ),
            )
            snapshot_id = int(cur.lastrowid)

            self.conn.execute("DELETE FROM hub_latest_findings WHERE agent_id = ?", (agent_id,))
            for f in findings:
                self.conn.execute(
                    """
                    INSERT INTO hub_latest_findings(
                        agent_id, snapshot_id, vuln_id, package_name, ecosystem,
                        installed_version, fixed_version, patch_status, severity,
                        cvss_score, is_kev, vendor_url, nvd_url,
                        app_name, component_role, category
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        agent_id,
                        snapshot_id,
                        str(f.get("vuln_id") or ""),
                        str(f.get("package_name") or ""),
                        str(f.get("ecosystem") or ""),
                        str(f.get("installed_version") or ""),
                        f.get("fixed_version"),
                        str(f.get("patch_status") or "unknown"),
                        str(f.get("severity") or "UNKNOWN"),
                        f.get("cvss_score"),
                        int(bool(f.get("is_kev", False))),
                        f.get("vendor_url"),
                        f.get("nvd_url"),
                        str(f.get("app_name") or ""),
                        str(f.get("component_role") or ""),
                        str(f.get("category") or ""),
                    ),
                )

            agent_ver = str(snapshot_payload.get("agent_version") or "").strip()
            self.conn.execute(
                """
                UPDATE hub_agents
                SET last_seen_at = ?,
                    last_ip = ?,
                    agent_version = COALESCE(NULLIF(?, ''), agent_version),
                    pending_action = NULL,
                    pending_action_at = NULL
                WHERE agent_id = ?
                """,
                (now_iso, client_ip, agent_ver, agent_id),
            )
            # Auto-prune older snapshots for this agent to keep local storage compact
            self.conn.execute(
                "DELETE FROM hub_snapshots WHERE agent_id = ? AND id < ?",
                (agent_id, snapshot_id),
            )
            self.conn.execute("COMMIT")
            return snapshot_id
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def get_latest_hub_snapshot_payload(self, agent_id: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            """
            SELECT id, received_at, snapshot_json
            FROM hub_snapshots
            WHERE agent_id = ?
            ORDER BY id DESC LIMIT 1
            """,
            (agent_id,),
        ).fetchone()
        if not row:
            return None
        data = json.loads(row["snapshot_json"])
        data["hub_received_at"] = row["received_at"]
        data["hub_snapshot_id"] = row["id"]
        return data

    def list_hub_snapshot_history(self, agent_id: str, limit: int = 30) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT id, received_at, scan_started_at, hostname, kernel_running,
                   reboot_required, upgradable_packages, cnt_critical, cnt_high,
                   cnt_medium, cnt_low, cnt_unpatched, cnt_kev, cnt_eol
            FROM hub_snapshots
            WHERE agent_id = ?
            ORDER BY id DESC LIMIT ?
            """,
            (agent_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def search_hub_findings(
        self,
        q: Optional[str] = None,
        severity: Optional[str] = None,
        patch_status: Optional[str] = None,
        is_kev: Optional[bool] = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        where = ["1=1"]
        params: list[Any] = []
        if q:
            like = f"%{q.strip()}%"
            where.append("(hf.vuln_id LIKE ? OR hf.package_name LIKE ? OR a.display_name LIKE ?)")
            params.extend([like, like, like])
        if severity:
            where.append("hf.severity = ?")
            params.append(severity.upper())
        if patch_status:
            if patch_status == "unpatched_group":
                where.append("hf.patch_status IN ('unpatched', 'under_investigation', 'eol_no_patch')")
            else:
                where.append("hf.patch_status = ?")
                params.append(patch_status)
        if is_kev:
            where.append("hf.is_kev = 1")

        where_sql = " AND ".join(where)
        rows = self.conn.execute(
            f"""
            SELECT hf.*, a.display_name AS agent_display_name, a.environment
            FROM hub_latest_findings hf
            JOIN hub_agents a ON a.agent_id = hf.agent_id
            WHERE {where_sql}
            ORDER BY
                CASE hf.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC,
                hf.is_kev DESC,
                hf.vuln_id ASC,
                a.display_name ASC
            LIMIT ?
            """,
            [*params, limit],
        ).fetchall()
        return [dict(r) for r in rows]
