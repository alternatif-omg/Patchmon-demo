"""Export reports in HTML, PDF, CSV, and JSON formats."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from patchmon import __version__
from patchmon.alerts.email_smtp import send_email_message
from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository


TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def build_agent_snapshot(repo: PatchmonRepository, scan_id: int) -> Optional[dict[str, Any]]:
    scan = repo.get_scan(scan_id)
    if not scan:
        return None
    snapshot = repo.get_host_snapshot(scan_id) or {}
    findings, _ = repo.query_findings(scan_id=scan_id, page=1, per_page=5000)
    packages, _ = repo.list_packages(scan_id=scan_id, limit=10000, offset=0)
    up_to_date = repo.list_up_to_date_packages(scan_id=scan_id, limit=5000)
    eol_records = repo.list_eol_records(scan_id)
    feeds = repo.list_feed_sync_states()
    topology = repo.get_scan_topology(scan_id)

    return {
        "schema_version": 2,
        "agent_version": __version__,
        "scan": scan,
        "host": snapshot,
        "topology": topology,
        "summary": {
            "total_packages": scan["total_packages"],
            "upgradable_packages": scan["upgradable_packages"],
            "critical": scan["cnt_critical"],
            "high": scan["cnt_high"],
            "medium": scan["cnt_medium"],
            "low": scan["cnt_low"],
            "unpatched": scan["cnt_unpatched"],
            "kev": scan["cnt_kev"],
            "eol": scan["cnt_eol"],
            "new_findings": scan["cnt_new_findings"],
        },
        "findings": findings,
        "up_to_date_packages": up_to_date,
        "eol": eol_records,
        "upgradable_packages": [p for p in packages if p.get("is_upgradable")],
        "feeds": feeds,
    }


def build_raw_inventory_snapshot(repo: PatchmonRepository, scan_id: int) -> Optional[dict[str, Any]]:
    """Build schema_version=3 raw inventory payload for centralized matching on PC Admin/Hub."""
    scan = repo.get_scan(scan_id)
    if not scan:
        return None
    snapshot = repo.get_host_snapshot(scan_id) or {}
    packages, _ = repo.list_packages(scan_id=scan_id, limit=20000, offset=0)
    eol_records = repo.list_eol_records(scan_id)
    topology = repo.get_scan_topology(scan_id)
    return {
        "schema_version": 3,
        "agent_version": __version__,
        "scan": scan,
        "host": snapshot,
        "topology": topology,
        "packages": packages,
        "eol": eol_records,
    }


def _build_minimal_pdf(lines: list[str]) -> bytes:
    """Pure-Python fallback PDF-1.4 generator when WeasyPrint is not installed."""
    def _esc(s: str) -> str:
        safe = s.encode("latin-1", "replace").decode("latin-1")
        return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    lines_per_page = 48
    pages_lines = [lines[i: i + lines_per_page] for i in range(0, max(1, len(lines)), lines_per_page)]
    objects: list[bytes] = []

    # 1: Catalog, 2: Pages, 3: Font
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    page_ids = []
    next_id = 4
    page_objs: list[bytes] = []
    for chunk in pages_lines:
        pid = next_id
        cid = next_id + 1
        next_id += 2
        page_ids.append(f"{pid} 0 R")
        stream_cmds = ["BT", "/F1 9 Tf", "40 760 Td", "14 TL"]
        for line in chunk:
            stream_cmds.append(f"({_esc(line)}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", "replace")
        page_objs.append(
            f"{pid} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {cid} 0 R >> endobj\n".encode("ascii")
        )
        page_objs.append(
            f"{cid} 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream endobj\n"
        )

    kids = " ".join(page_ids)
    objects.append(f"2 0 obj << /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >> endobj\n".encode("ascii"))
    objects.append(b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n")
    objects.extend(page_objs)

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return buf.getvalue()


class ReportExporter:
    """Renders scan reports in HTML, PDF, CSV, and JSON."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db
        self.jinja = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def _load_report_data(
        self, scan_id: Optional[int] = None, unpatched_only: bool = False
    ) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        with self.db.connect() as conn:
            repo = PatchmonRepository(conn)
            scan = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
            if not scan:
                raise ValueError("Belum ada hasil scan yang selesai.")
            sid = int(scan["id"])
            snapshot = repo.get_host_snapshot(sid) or {"hostname": "unknown", "os_name": "Linux", "os_version": "", "arch": "", "kernel_running": ""}
            findings, _ = repo.query_findings(
                scan_id=sid,
                patch_status="unpatched_group" if unpatched_only else None,
                page=1,
                per_page=5000,
            )
            eol_records = repo.list_eol_records(sid)
        return scan, snapshot, findings, eol_records

    def render_html(self, scan_id: Optional[int] = None, unpatched_only: bool = False) -> tuple[str, str]:
        scan, snapshot, findings, eol_records = self._load_report_data(scan_id, unpatched_only)
        for f in findings:
            f["has_poc"] = any(isinstance(r, dict) and r.get("type") == "poc" for r in (f.get("references") or []))
        unpatched = [f for f in findings if f["patch_status"] in ("unpatched", "eol_no_patch")]
        tpl = self.jinja.get_template("report.html")
        html_str = tpl.render(
            scan=scan,
            snapshot=snapshot,
            findings=findings,
            unpatched_findings=unpatched,
            eol_records=eol_records,
        )
        fname = f"patchmon-{snapshot.get('hostname', 'server')}-{scan['started_at'][:10]}.html"
        return html_str, fname

    def render_pdf(self, scan_id: Optional[int] = None, unpatched_only: bool = False) -> tuple[bytes, str]:
        html_str, html_fname = self.render_html(scan_id, unpatched_only)
        pdf_fname = html_fname.rsplit(".", 1)[0] + ".pdf"
        try:
            from weasyprint import HTML  # type: ignore

            return HTML(string=html_str).write_pdf(), pdf_fname
        except Exception:
            scan, snapshot, findings, eol_records = self._load_report_data(scan_id, unpatched_only)
            lines = [
                f"patchmon Security & Patch Report - {snapshot.get('hostname', 'server')}",
                f"OS: {snapshot.get('os_name')} {snapshot.get('os_version')} ({snapshot.get('arch')}) | Kernel: {snapshot.get('kernel_running')}",
                f"Scan Date: {scan['started_at']} | Reboot Required: {'YES' if snapshot.get('reboot_required') else 'NO'}",
                f"Summary: Critical={scan['cnt_critical']} High={scan['cnt_high']} Medium={scan['cnt_medium']} Unpatched={scan['cnt_unpatched']} EOL={scan['cnt_eol']}",
                "-" * 92,
                "FINDINGS:",
            ]
            for f in findings[:250]:
                fix = f.get("fixed_version") or "UNPATCHED"
                lines.append(
                    f"[{f['severity']}] {f['vuln_id']} | {f['package_name']} ({f['installed_version']}) -> {f['patch_status']} ({fix})"
                )
                if f.get("vendor_url"):
                    lines.append(f"   Tracker: {f['vendor_url']}")
            if eol_records:
                lines.extend(["-" * 92, "EOL STATUS:"])
                for e in eol_records:
                    lines.append(f"{e['display_name']} ({e['installed_version']}) -> {e['eol_status']} (EOL: {e.get('eol_date') or '-'})")
            return _build_minimal_pdf(lines), pdf_fname

    def render_csv(self, scan_id: Optional[int] = None, unpatched_only: bool = False) -> tuple[str, str]:
        scan, snapshot, findings, _ = self._load_report_data(scan_id, unpatched_only)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "scan_date", "hostname", "ecosystem", "package", "source_package",
            "installed_version", "fixed_version", "patch_status", "vuln_id",
            "severity", "cvss_score", "is_kev", "has_poc", "epss_score", "data_source",
            "remediation_cmd", "vendor_url", "nvd_url", "triage_status",
        ])
        for f in findings:
            has_poc = any(isinstance(r, dict) and r.get("type") == "poc" for r in (f.get("references") or []))
            writer.writerow([
                scan["started_at"],
                snapshot.get("hostname", ""),
                f["ecosystem"],
                f["package_name"],
                f.get("source_name") or "",
                f["installed_version"],
                f.get("fixed_version") or "",
                f["patch_status"],
                f["vuln_id"],
                f["severity"],
                f.get("cvss_score") if f.get("cvss_score") is not None else "",
                int(bool(f.get("is_kev"))),
                int(has_poc),
                f.get("epss_score") if f.get("epss_score") is not None else "",
                f["data_source"],
                f.get("remediation_cmd") or "",
                f.get("vendor_url") or "",
                f.get("nvd_url") or "",
                f.get("triage_status") or "open",
            ])
        fname = f"patchmon-{snapshot.get('hostname', 'server')}-{scan['started_at'][:10]}.csv"
        return buf.getvalue(), fname

    def render_json(self, scan_id: Optional[int] = None) -> tuple[str, str]:
        with self.db.connect() as conn:
            repo = PatchmonRepository(conn)
            target = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
            if not target:
                raise ValueError("Belum ada hasil scan yang selesai.")
            payload = build_agent_snapshot(repo, int(target["id"]))
        hostname = (payload or {}).get("host", {}).get("hostname", "server")
        date_s = target["started_at"][:10]
        return json.dumps(payload, indent=2), f"patchmon-{hostname}-{date_s}.json"

    def _build_weekly_fleet_summary(self, config: PatchmonConfig, scan_id: Optional[int] = None) -> dict[str, Any]:
        """Build weekly executive summary from the exact same Dashboard viewmodel across all servers."""
        from patchmon.web.dashboard_data import filter_unified_dashboard, load_unified_state

        with self.db.connect() as conn:
            repo = PatchmonRepository(conn)
            unified = load_unified_state(repo, stale_hours=config.hub_mode.stale_hours)

        servers = unified.get("servers") or []
        if not servers:
            scan, snapshot, _, _ = self._load_report_data(scan_id)
            return {
                "report_date": str(scan.get("started_at") or "")[:10],
                "servers": [{"name": snapshot.get("hostname", "server"), "os": f"{snapshot.get('os_name', '')} {snapshot.get('os_version', '')}".strip(), "status": "online", "reboot_required": bool(snapshot.get("reboot_required")), "reboot_days_pending": int(snapshot.get("reboot_days_pending") or 0)}],
                "stats": {
                    "servers_total": 1,
                    "servers_online": 1,
                    "unpatched_total": int(scan.get("cnt_unpatched") or 0),
                    "unpatched_crit": int(scan.get("cnt_critical") or 0),
                    "unpatched_high": int(scan.get("cnt_high") or 0),
                    "patched_total": max(0, int(scan.get("cnt_critical") or 0) + int(scan.get("cnt_high") or 0)),
                    "reboot_count": 1 if snapshot.get("reboot_required") else 0,
                    "eol_count": int(scan.get("cnt_eol") or 0),
                    "latest_total": 0,
                },
                "unpatched_rows": [],
                "patched_rows": [],
                "eol_alerts": [],
                "fallback_scan_id": scan.get("id"),
            }

        lb_groups = config.hub_mode.lb_groups
        vm_unp = filter_unified_dashboard(unified, tab="unpatched", show_all=True, per_page=100, lb_groups=lb_groups)
        vm_pat = filter_unified_dashboard(unified, tab="patched", show_all=True, per_page=100, lb_groups=lb_groups)

        def _flatten_rows(vm: dict[str, Any], is_unpatched: bool) -> list[dict[str, Any]]:
            rows: list[dict[str, Any]] = []
            for ag in vm.get("package_groups") or []:
                app_name = str(ag.get("app_name") or "Sistem")
                lb_info = ag.get("lb_info")
                lb_text = f"{lb_info['label']} ({lb_info['done']}/{lb_info['total']} selesai)" if lb_info else ""
                for pkg in ag.get("packages") or []:
                    mits = list(pkg.get("specific_mitigations") or [])
                    remed = str(pkg.get("remediation_update") or "").strip()
                    action = (mits[0] if mits else "") if is_unpatched else (remed or (mits[0] if mits else ""))
                    if not action:
                        action = (
                            f"Batasi akses jaringan/WAF pada {app_name} sementara menunggu patch vendor."
                            if is_unpatched
                            else f"Terapkan update paket {pkg.get('source_pkg', '')}."
                        )
                    rows.append(
                        {
                            "app_name": app_name,
                            "lb_text": lb_text,
                            "package": str(pkg.get("pkg_summary_line") or pkg.get("source_pkg") or "-"),
                            "cve_count": int(pkg.get("unique_cve_count") or 0),
                            "crit": int((pkg.get("severity_counts") or {}).get("CRITICAL") or 0),
                            "high": int((pkg.get("severity_counts") or {}).get("HIGH") or 0),
                            "max_cvss": float(pkg.get("max_cvss") or 0.0),
                            "is_exploited": bool(pkg.get("is_exploited")),
                            "has_poc": bool(pkg.get("has_poc")),
                            "servers": [str(s.get("server_name") or "") for s in (pkg.get("servers") or [])],
                            "action": action,
                            "cve_preview": str(pkg.get("cve_preview") or ""),
                        }
                    )
            return rows

        stats = dict(vm_unp.get("stats") or {})
        latest_st = max(
            (str(s.get("last_scan") or s.get("last_scan_at") or "") for s in servers if str(s.get("last_scan") or s.get("last_scan_at") or "")[:4].isdigit()),
            default="",
        )
        rep_date = latest_st[:10] if len(latest_st) >= 10 else datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return {
            "report_date": rep_date,
            "last_scan_at": latest_st,
            "servers": servers,
            "stats": stats,
            "unpatched_rows": _flatten_rows(vm_unp, True),
            "patched_rows": _flatten_rows(vm_pat, False),
            "eol_alerts": list(vm_unp.get("eol_alerts") or []),
            "fallback_scan_id": None,
        }

    def _render_weekly_fleet_pdf(self, fleet: dict[str, Any]) -> tuple[bytes, str]:
        st = fleet["stats"]
        lines = [
            f"patchmon Laporan Eksekutif Mingguan ({fleet['report_date']})",
            f"Server Online: {st.get('servers_online', 0)}/{st.get('servers_total', 0)} | Perlu Reboot: {st.get('reboot_count', 0)} | Komponen EOL: {st.get('eol_count', 0)}",
            f"Belum Ada Patch: {st.get('unpatched_total', 0)} CVE ({st.get('unpatched_crit', 0)} Critical, {st.get('unpatched_high', 0)} High)",
            f"Siap Di-update (Sudah Ada Patch): {st.get('patched_total', 0)} CVE ({st.get('patched_high_crit', 0)} High/Critical)",
            "-" * 92,
            "1. STATUS SERVER:",
        ]
        for s in fleet["servers"]:
            reb = f"PERLU REBOOT ({s.get('reboot_days_pending', 0)} hari)" if s.get("reboot_required") else "Normal"
            lines.append(f"  - {s.get('name')} [{s.get('status')}] ({s.get('os', '')}) | Reboot: {reb}")
        lines.extend(["-" * 92, "2. BUTUH PERHATIAN SEGERA (BELUM ADA PATCH + MITIGASI):"])
        for r in (fleet["unpatched_rows"] or [])[:25]:
            flags = []
            if r["is_exploited"]:
                flags.append("KEV")
            if r["has_poc"]:
                flags.append("PoC Publik")
            ftxt = f" [{', '.join(flags)}]" if flags else ""
            lines.append(f"  - [{r['app_name']}] {r['package']}: {r['cve_count']} CVE (CVSS {r['max_cvss']:.1f}){ftxt} @ {', '.join(r['servers'])}")
            lines.append(f"    Mitigasi: {r['action'][:110]}")
        lines.extend(["-" * 92, "3. SIAP DI-UPDATE (SUDAH ADA PATCH):"])
        for r in (fleet["patched_rows"] or [])[:25]:
            lb = f" | {r['lb_text']}" if r["lb_text"] else ""
            lines.append(f"  - [{r['app_name']}] {r['package']}: {r['cve_count']} CVE @ {', '.join(r['servers'])}{lb}")
            lines.append(f"    Aksi: {r['action'][:110]}")
        if fleet["eol_alerts"]:
            lines.extend(["-" * 92, "4. PERINGATAN END-OF-LIFE (EOL):"])
            for e in fleet["eol_alerts"]:
                srvs = ", ".join(s["server_name"] for s in e.get("servers") or [])
                lines.append(f"  - [{e['app_name']}] {e['display_name']} ({e['installed_version']}) EOL {e.get('eol_date') or '-'} @ {srvs}")
                lines.append(f"    Saran: {e.get('remediation_cmd', '')[:110]}")
        return _build_minimal_pdf(lines), f"patchmon-ringkasan-mingguan-{fleet['report_date']}.pdf"

    async def send_weekly_email(self, config: PatchmonConfig, scan_id: Optional[int] = None) -> tuple[bool, Optional[str]]:
        if not config.alerts.email.enabled:
            return False, "Channel email SMTP belum diaktifkan."
        fleet = self._build_weekly_fleet_summary(config, scan_id=scan_id)
        st = fleet["stats"]
        tpl = self.jinja.get_template("weekly_email.html")
        html_body = tpl.render(fleet=fleet, st=st)
        text_body = (
            f"Laporan Mingguan patchmon ({fleet['report_date']})\n"
            f"Server Online: {st.get('servers_online', 0)}/{st.get('servers_total', 0)} | "
            f"Belum Ada Patch: {st.get('unpatched_total', 0)} ({st.get('unpatched_crit', 0)} Critical, {st.get('unpatched_high', 0)} High) | "
            f"Siap Update: {st.get('patched_total', 0)} | EOL: {st.get('eol_count', 0)}\n"
        )
        fmt = (config.reports.weekly_attachment_format or "pdf").lower()
        if fmt == "csv":
            csv_str, fname = self.render_csv(scan_id or fleet.get("fallback_scan_id"))
            att = (fname, csv_str.encode("utf-8"), "text/csv")
        elif fmt == "html":
            html_rep, fname = self.render_html(scan_id or fleet.get("fallback_scan_id"))
            att = (fname, html_rep.encode("utf-8"), "text/html")
        else:
            content, fname = self._render_weekly_fleet_pdf(fleet)
            att = (fname, content, "application/pdf")

        return await send_email_message(
            cfg=config.alerts.email,
            password=config.secrets.smtp_password,
            subject=f"[patchmon] Laporan Eksekutif Mingguan ({st.get('servers_online', 0)}/{st.get('servers_total', 0)} Server · {fleet['report_date']})",
            text_body=text_body,
            html_body=html_body,
            attachment=att,
        )
