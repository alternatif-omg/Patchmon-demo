"""Anti-spam alert evaluator, quiet-hours scheduler, and digest dispatcher."""

from __future__ import annotations

import json
from datetime import datetime, time, timedelta, timezone
from typing import Any, Optional
from zoneinfo import ZoneInfo

from patchmon.alerts.email_smtp import send_email_message
from patchmon.alerts.telegram import escape_tg_html, send_telegram_message
from patchmon.alerts.templates import (
    DEFAULT_EMAIL_HTML_TEMPLATE,
    DEFAULT_TELEGRAM_HTML_TEMPLATE,
    render_multi_digest_email_html,
    render_notification_template,
)
from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.engine.diff import DiffSummary
from patchmon.models import EolRecord, FindingItem, HostSnapshot, PatchStatus, Severity


def _sev_rank(sev: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}.get(sev.upper(), 0)


def _build_finding_alert_guidance(f: FindingItem) -> tuple[str, bool, str]:
    """Return (status_label, has_patch, mitigation_step) distinguishing patched vs unpatched-mitigable findings."""
    v = f.vulnerability
    vnote = str(f.vendor_status_note or "").strip()
    kev_act = str(v.kev_required_action or "").strip()
    has_canonical_mit = "mitigasi resmi canonical:" in vnote.lower()
    poc_urls = [str(r.url) for r in (v.references or []) if getattr(r, "type", "") == "poc" and getattr(r, "url", "")]
    poc_tag = " · PoC Publik" if poc_urls else ""

    if f.patch_status in (PatchStatus.PATCHED_AVAILABLE, PatchStatus.PATCHED_UPSTREAM_ONLY):
        suffix = " (Upstream)" if f.patch_status == PatchStatus.PATCHED_UPSTREAM_ONLY else ""
        label = (
            f"Sudah Ada Patch{suffix} · Fix: {f.fixed_version}{poc_tag}"
            if f.fixed_version
            else f"Sudah Ada Patch{suffix}{poc_tag}"
        )
        mitigation = (f.remediation_cmd or "").strip() or (
            f"Upgrade {f.package.name} ke versi >= {f.fixed_version}"
            if f.fixed_version
            else f"Terapkan update resmi paket {f.package.name} dari vendor"
        )
        if poc_urls:
            mitigation = f"{mitigation} | PoC Publik: {poc_urls[0]}"
        return label, True, mitigation

    mit_parts: list[str] = []
    if has_canonical_mit:
        mit_parts.append(vnote)
    if v.is_kev and kev_act:
        mit_parts.append(f"CISA KEV: {kev_act}")
    if f.patch_status == PatchStatus.EOL_NO_PATCH:
        mit_parts.append(
            (f.remediation_cmd or "").strip()
            or f"Rilis {f.package.name} sudah EOL (tanpa patch vendor); migrasi ke versi aktif yang didukung."
        )
    if not mit_parts:
        if (f.remediation_cmd or "").strip():
            mit_parts.append(str(f.remediation_cmd).strip())
        else:
            app_or_pkg = str(f.package.extra.get("app_name") or f.package.name)
            mit_parts.append(
                f"Belum ada patch vendor: batasi akses port/firewall dan terapkan aturan WAF/mitigasi pada {app_or_pkg}."
            )
    if poc_urls:
        mit_parts.append(f"PoC Publik: {poc_urls[0]}")

    prefix = "Belum Ada Patch (EOL)" if f.patch_status == PatchStatus.EOL_NO_PATCH else "Belum Ada Patch"
    return f"{prefix} · Ada Info Mitigasi{poc_tag}", False, " | ".join(mit_parts)


def _parse_hhmm(val: str, default: tuple[int, int]) -> time:
    try:
        hh, mm = val.strip().split(":", 1)
        return time(int(hh), int(mm))
    except Exception:
        return time(*default)


class AlertEvaluator:
    """Evaluates scan diffs against anti-spam rules and quiet-hours schedule."""

    def __init__(self, config: PatchmonConfig, db: DatabaseManager) -> None:
        self.config = config
        self.db = db

    def _get_tz(self) -> ZoneInfo:
        try:
            return ZoneInfo(self.config.alerts.schedule.timezone)
        except Exception:
            return ZoneInfo("UTC")

    def is_muted(self, now_utc: datetime) -> bool:
        muted_until = self.config.alerts.anti_spam.muted_until
        if not muted_until:
            return False
        try:
            dt = datetime.fromisoformat(muted_until.replace("Z", "+00:00"))
            return now_utc < dt
        except ValueError:
            return False

    def is_in_quiet_hours(self, now_utc: datetime) -> bool:
        sched = self.config.alerts.schedule
        local_dt = now_utc.astimezone(self._get_tz())
        if sched.weekdays_only and local_dt.weekday() >= 5:
            return True
        qh = sched.quiet_hours
        if not qh.enabled:
            return False
        start_t = _parse_hhmm(qh.start, (22, 0))
        end_t = _parse_hhmm(qh.end, (7, 0))
        cur_t = local_dt.time()
        if start_t <= end_t:
            return start_t <= cur_t < end_t
        return cur_t >= start_t or cur_t < end_t

    def compute_next_delivery_utc(self, now_utc: datetime) -> datetime:
        """Compute next allowed UTC delivery timestamp honoring daily_window, weekdays_only, and quiet_hours."""
        tz = self._get_tz()
        sched = self.config.alerts.schedule
        local_dt = now_utc.astimezone(tz)

        if sched.delivery_mode == "daily_window":
            send_t = _parse_hhmm(sched.daily_send_time, (8, 0))
            candidate = local_dt.replace(hour=send_t.hour, minute=send_t.minute, second=0, microsecond=0)
            if candidate <= local_dt:
                candidate += timedelta(days=1)
        else:
            # digest_per_scan blocked by quiet hours -> schedule right at quiet_hours.end
            end_t = _parse_hhmm(sched.quiet_hours.end, (7, 0))
            candidate = local_dt.replace(hour=end_t.hour, minute=end_t.minute, second=0, microsecond=0)
            if candidate <= local_dt:
                candidate += timedelta(days=1)

        while sched.weekdays_only and candidate.weekday() >= 5:
            candidate += timedelta(days=1)

        return candidate.astimezone(timezone.utc)

    async def evaluate_and_dispatch(
        self,
        scan_id: int,
        trigger_type: str,
        snapshot: HostSnapshot,
        diff_summary: DiffSummary,
        eol_records: list[EolRecord],
        now_utc: Optional[datetime] = None,
    ) -> dict[str, Any]:
        alerts_cfg = self.config.alerts
        if not alerts_cfg.enabled:
            return {"status": "disabled"}

        if not (alerts_cfg.telegram.enabled or alerts_cfg.email.enabled):
            return {"status": "no_channels"}

        if trigger_type == "manual" and alerts_cfg.anti_spam.ignore_manual_scan_alerts:
            return {"status": "ignored_manual_scan"}

        if alerts_cfg.schedule.delivery_mode == "weekly_only":
            return {"status": "deferred_to_weekly"}

        now_utc = now_utc or datetime.now(timezone.utc)
        if self.is_muted(now_utc):
            return {"status": "muted"}

        min_rank = _sev_rank(alerts_cfg.rules.min_severity)
        candidates: list[dict[str, Any]] = []

        # 1. New findings (never repeat existing findings)
        findings_pool: list[FindingItem] = (
            diff_summary.new_findings if alerts_cfg.rules.alert_on_new_findings_only else diff_summary.new_findings
        )
        for f in findings_pool:
            v = f.vulnerability
            is_unpatched = f.patch_status in (PatchStatus.UNPATCHED, PatchStatus.EOL_NO_PATCH)
            meets_sev = v.severity.rank >= min_rank
            meets_cvss = (
                v.cvss_score is not None and v.cvss_score >= alerts_cfg.rules.min_cvss
            ) if alerts_cfg.rules.min_cvss > 0 else meets_sev
            meets_unpatched_high = alerts_cfg.rules.alert_on_unpatched_high and is_unpatched and v.severity.rank >= Severity.HIGH.rank
            if not (meets_sev or meets_cvss or meets_unpatched_high):
                continue

            urgent = v.severity == Severity.CRITICAL
            status_label, has_patch, mitigation = _build_finding_alert_guidance(f)
            candidates.append(
                {
                    "alert_type": "unpatched_high" if is_unpatched else "new_cve",
                    "dedup_key": f"finding:{f.fingerprint}:{f.patch_status.value}",
                    "severity": v.severity.value,
                    "is_urgent_bypass": urgent,
                    "cooldown_days": 0,  # never repeat identical finding
                    "title": f"{v.vuln_id} ({f.package.name})",
                    "cve_id": v.vuln_id,
                    "cvss_score": f"{v.cvss_score:.1f}" if v.cvss_score is not None else "-",
                    "package_name": f"{f.package.name} ({f.package.installed_version})",
                    "instance_name": str(f.package.extra.get("app_name") or "OS Server"),
                    "patch_status_label": status_label,
                    "has_patch": has_patch,
                    "mitigation": mitigation,
                    "detail": f"{status_label} | Mitigasi: {mitigation}",
                    "url": f.vendor_url or v.osv_url or "",
                }
            )

        # 2. Patch newly released for previously unpatched CVE
        if alerts_cfg.rules.alert_on_patch_newly_released:
            for f in diff_summary.patch_released_findings:
                v = f.vulnerability
                mitigation = (f.remediation_cmd or "").strip() or (
                    f"Upgrade {f.package.name} ke versi >= {f.fixed_version}"
                    if f.fixed_version
                    else f"Terapkan update resmi paket {f.package.name} (apt/dnf)"
                )
                status_label = (
                    f"Sudah Ada Patch (Baru Rilis · Fix: {f.fixed_version})"
                    if f.fixed_version
                    else "Sudah Ada Patch (Baru Rilis)"
                )
                candidates.append(
                    {
                        "alert_type": "patch_released",
                        "dedup_key": f"patch_released:{f.fingerprint}:{f.fixed_version or 'avail'}",
                        "severity": v.severity.value,
                        "is_urgent_bypass": False,
                        "cooldown_days": 30,
                        "title": f"Patch Rilis: {v.vuln_id} ({f.package.name})",
                        "cve_id": v.vuln_id,
                        "cvss_score": f"{v.cvss_score:.1f}" if v.cvss_score is not None else "-",
                        "package_name": f"{f.package.name} ({f.package.installed_version})",
                        "instance_name": str(f.package.extra.get("app_name") or "OS Server"),
                        "patch_status_label": status_label,
                        "has_patch": True,
                        "mitigation": mitigation,
                        "detail": f"{status_label} | Mitigasi: {mitigation}",
                        "url": f.vendor_url or v.osv_url or "",
                    }
                )

        # 3. Reboot overdue (> 7 days)
        if snapshot.reboot_required and snapshot.reboot_days_pending >= alerts_cfg.rules.reboot_overdue_days:
            status_label = "Sudah Ada Patch (Menunggu Reboot)"
            mitigation = "sudo reboot"
            candidates.append(
                {
                    "alert_type": "reboot_overdue",
                    "dedup_key": f"reboot:{snapshot.reboot_required_since or snapshot.hostname}",
                    "severity": "HIGH",
                    "is_urgent_bypass": False,
                    "cooldown_days": alerts_cfg.anti_spam.reboot_remind_interval_days,
                    "title": f"Server Perlu Reboot ({snapshot.reboot_days_pending} hari)",
                    "cve_id": "REBOOT-REQUIRED",
                    "cvss_score": "-",
                    "package_name": snapshot.kernel_running,
                    "instance_name": "Kernel Linux",
                    "patch_status_label": status_label,
                    "has_patch": True,
                    "mitigation": mitigation,
                    "detail": f"Kernel aktif {snapshot.kernel_running}"
                    + (f" -> terbaru {snapshot.kernel_latest_installed}" if snapshot.kernel_latest_installed else ""),
                    "url": "",
                }
            )

        # 4. EOL milestone reminders (only on [90, 30, 7, 0] days)
        milestones = sorted(alerts_cfg.anti_spam.eol_milestone_days, reverse=True)
        for eol in eol_records:
            if eol.is_eol:
                ms = 0
            elif eol.days_to_eol is not None:
                matched_ms = [m for m in milestones if eol.days_to_eol <= m]
                if not matched_ms:
                    continue
                ms = min(matched_ms)
            else:
                continue
            status_label = "Belum Ada Patch (EOL) · Ada Info Mitigasi" if eol.is_eol else "Mendekati EOL · Perlu Migrasi"
            mitigation = f"Upgrade/migrasi {eol.display_name} ke rilis aktif yang didukung vendor"
            candidates.append(
                {
                    "alert_type": "eol_warning",
                    "dedup_key": f"eol:{eol.product_slug}:{eol.cycle}:m{ms}",
                    "severity": "HIGH" if ms <= 7 else "MEDIUM",
                    "is_urgent_bypass": False,
                    "cooldown_days": 365,
                    "title": f"EOL Alert: {eol.display_name}",
                    "cve_id": f"EOL-{eol.product_slug.upper()}-{eol.cycle}",
                    "cvss_score": "-",
                    "package_name": eol.display_name,
                    "instance_name": "Siklus Rilis",
                    "patch_status_label": status_label,
                    "has_patch": False,
                    "mitigation": mitigation,
                    "detail": "Sudah EOL" if eol.is_eol else f"EOL dalam {eol.days_to_eol} hari ({eol.eol_date})",
                    "url": eol.reference_url,
                }
            )

        if not candidates:
            return {"status": "nothing_to_alert"}

        # Filter out previously alerted items using dedup_key + cooldown
        with self.db.connect() as conn:
            repo = PatchmonRepository(conn)
            fresh_items = [
                c
                for c in candidates
                if not repo.has_recent_alert_dedup(c["dedup_key"], c["cooldown_days"])
            ]
            if not fresh_items:
                return {"status": "deduplicated_all"}

            has_urgent_bypass = (
                alerts_cfg.schedule.quiet_hours.bypass_for_critical
                and any(c["is_urgent_bypass"] for c in fresh_items)
            )
            must_defer = (
                alerts_cfg.schedule.delivery_mode == "daily_window" or self.is_in_quiet_hours(now_utc)
            ) and not has_urgent_bypass

            if must_defer:
                deliver_after = self.compute_next_delivery_utc(now_utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                for c in fresh_items:
                    repo.enqueue_alert(
                        scan_id=scan_id,
                        alert_type=c["alert_type"],
                        dedup_key=c["dedup_key"],
                        severity=c["severity"],
                        is_urgent_bypass=bool(c["is_urgent_bypass"]),
                        item=c,
                        deliver_after=deliver_after,
                    )
                return {"status": "queued", "count": len(fresh_items), "deliver_after": deliver_after}

        # Send consolidated 1 digest immediately
        res = await self._dispatch_digest(
            scan_id=scan_id,
            hostname=snapshot.hostname,
            items=fresh_items,
            now_utc=now_utc,
        )
        return res

    async def flush_due_queue(self, now_utc: Optional[datetime] = None) -> dict[str, Any]:
        """Flush pending queued alerts whose delivery window has arrived."""
        if not self.config.alerts.enabled:
            return {"status": "disabled"}
        now_utc = now_utc or datetime.now(timezone.utc)
        if self.is_muted(now_utc) or self.is_in_quiet_hours(now_utc):
            return {"status": "held_by_schedule"}

        now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.db.connect() as conn:
            repo = PatchmonRepository(conn)
            due_rows = repo.list_due_queued_alerts(now_iso)
            if not due_rows:
                return {"status": "empty"}
            latest_scan = repo.get_latest_completed_scan()
            snap = repo.get_host_snapshot(latest_scan["id"]) if latest_scan else None
            hostname = snap["hostname"] if snap else "linux-server"

        items = [json.loads(r["item_json"]) for r in due_rows]
        scan_id = due_rows[0].get("scan_id")
        res = await self._dispatch_digest(scan_id=scan_id, hostname=hostname, items=items, now_utc=now_utc)

        if res.get("sent_any"):
            with self.db.connect() as conn:
                PatchmonRepository(conn).mark_queue_items_sent([int(r["id"]) for r in due_rows])
        return res

    async def _dispatch_digest(
        self,
        scan_id: Optional[int],
        hostname: str,
        items: list[dict[str, Any]],
        now_utc: datetime,
    ) -> dict[str, Any]:
        # Sort highest severity first
        sorted_items = sorted(items, key=lambda x: _sev_rank(x.get("severity", "LOW")), reverse=True)
        max_items = self.config.alerts.anti_spam.max_items_per_message
        shown = sorted_items[:max_items]
        extra_cnt = max(0, len(sorted_items) - len(shown))

        subject = f"[patchmon] {hostname}: {len(sorted_items)} temuan/peringatan baru"
        text_lines = [f"Server: {hostname}", f"Total item baru: {len(sorted_items)}", ""]
        tg_lines = [f"<b>[patchmon] {escape_tg_html(hostname)}</b>", f"Ringkasan: <b>{len(sorted_items)}</b> item perlu perhatian", ""]

        for idx, it in enumerate(shown, start=1):
            sev = it.get("severity", "INFO")
            title = it.get("title", "")
            status_lbl = str(it.get("patch_status_label") or "").strip()
            detail = str(it.get("detail") or "")
            mitigation = str(it.get("mitigation") or "").strip()
            url = it.get("url", "")
            text_head = f"{idx}. [{sev}] {title} — {status_lbl or detail}"
            if mitigation:
                text_head += f" | Mitigasi: {mitigation}"
            if url:
                text_head += f" ({url})"
            text_lines.append(text_head)

            tg_parts = [f"{idx}. <b>[{escape_tg_html(sev)}]</b> {escape_tg_html(title)}"]
            if status_lbl:
                tg_parts.append(f"   Status: <b>{escape_tg_html(status_lbl)}</b>")
            elif detail:
                tg_parts.append(f"   {escape_tg_html(detail)}")
            if mitigation:
                tg_parts.append(f"   Mitigasi: <code>{escape_tg_html(mitigation)}</code>")
            if url:
                tg_parts.append(f'   <a href="{escape_tg_html(url)}">Lihat Sumber Resmi</a>')
            tg_lines.append("\n".join(tg_parts))

        if extra_cnt > 0:
            note = f"... dan {extra_cnt} item lainnya. Buka dashboard patchmon via SSH tunnel untuk detail lengkap."
            text_lines.extend(["", note])
            tg_lines.extend(["", f"<i>{escape_tg_html(note)}</i>"])

        text_body = "\n".join(text_lines)

        # Build HTML email body & Telegram HTML body using configured template (or default)
        scan_time_str = now_utc.astimezone(self._get_tz()).strftime("%Y-%m-%d %H:%M")
        top = sorted_items[0]
        ctx_vars = {
            "server_name": hostname,
            "instance_name": str(top.get("instance_name") or "OS Server"),
            "cve_id": str(top.get("cve_id") or top.get("title") or "-"),
            "severity": str(top.get("severity") or "HIGH"),
            "cvss_score": str(top.get("cvss_score") or "-"),
            "package": str(top.get("package_name") or top.get("title") or "-"),
            "patch_status": str(top.get("patch_status_label") or top.get("detail") or "Belum Ada Patch"),
            "mitigation": str(top.get("mitigation") or "Buka dashboard PatchMon untuk langkah mitigasi lengkap."),
            "source_url": str(top.get("url") or "https://ubuntu.com/security/cves"),
            "scan_time": scan_time_str,
        }
        if len(sorted_items) > 1:
            html_email_body = render_multi_digest_email_html(
                hostname=hostname,
                sorted_items=sorted_items,
                shown_items=shown,
                extra_count=extra_cnt,
                scan_time=scan_time_str,
            )
            tg_body = "\n".join(tg_lines)
        else:
            email_tpl = self.config.alerts.email.html_template.strip() or DEFAULT_EMAIL_HTML_TEMPLATE
            html_email_body = render_notification_template(email_tpl, ctx_vars, is_telegram=False)
            tg_tpl = self.config.alerts.telegram.html_template.strip() or DEFAULT_TELEGRAM_HTML_TEMPLATE
            tg_body = render_notification_template(tg_tpl, ctx_vars, is_telegram=True)

        day_start_utc = now_utc.astimezone(self._get_tz()).replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        daily_cap = self.config.alerts.anti_spam.max_alerts_per_day_per_channel
        sent_any = False
        results: dict[str, str] = {}

        if self.config.alerts.telegram.enabled:
            with self.db.connect() as conn:
                cnt = PatchmonRepository(conn).count_sent_alerts_since("telegram", day_start_utc)
            if cnt >= daily_cap:
                results["telegram"] = "suppressed_cap"
                self._record_channel_history(scan_id, sorted_items, "telegram", subject, text_body, "suppressed_cap", "Daily cap reached")
            else:
                ok, err = await send_telegram_message(
                    bot_token=self.config.secrets.telegram_bot_token,
                    chat_id=self.config.alerts.telegram.chat_id,
                    text=tg_body,
                    proxy_url=self.config.feeds.proxy_url,
                    thread_id=self.config.alerts.telegram.thread_id,
                )
                status = "sent" if ok else "failed"
                results["telegram"] = status
                if ok:
                    sent_any = True
                self._record_channel_history(scan_id, sorted_items, "telegram", subject, text_body, status, err)

        if self.config.alerts.email.enabled:
            with self.db.connect() as conn:
                cnt = PatchmonRepository(conn).count_sent_alerts_since("email", day_start_utc)
            if cnt >= daily_cap:
                results["email"] = "suppressed_cap"
                self._record_channel_history(scan_id, sorted_items, "email", subject, text_body, "suppressed_cap", "Daily cap reached")
            else:
                ok, err = await send_email_message(
                    cfg=self.config.alerts.email,
                    password=self.config.secrets.smtp_password,
                    subject=subject,
                    text_body=text_body,
                    html_body=html_email_body,
                )
                status = "sent" if ok else "failed"
                results["email"] = status
                if ok:
                    sent_any = True
                self._record_channel_history(scan_id, sorted_items, "email", subject, text_body, status, err)

        return {"status": "dispatched", "sent_any": sent_any, "channels": results, "items_count": len(sorted_items)}

    def _record_channel_history(
        self,
        scan_id: Optional[int],
        items: list[dict[str, Any]],
        channel: str,
        subject: str,
        summary: str,
        delivery_status: str,
        error_message: Optional[str],
    ) -> None:
        with self.db.connect() as conn:
            repo = PatchmonRepository(conn)
            for it in items:
                repo.record_alert_history(
                    scan_id=scan_id,
                    alert_type=it.get("alert_type", "digest"),
                    dedup_key=it["dedup_key"],
                    channel=channel,
                    severity=it.get("severity"),
                    subject=subject,
                    payload_summary=summary[:1000],
                    delivery_status=delivery_status,
                    error_message=error_message,
                )
