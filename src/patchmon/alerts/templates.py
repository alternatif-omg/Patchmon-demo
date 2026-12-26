"""Default HTML templates and safe variable rendering for Email & Telegram notifications."""

from __future__ import annotations

import html
from typing import Any, Mapping, Sequence


DEFAULT_EMAIL_HTML_TEMPLATE = """<div style="font-family:Segoe UI,Arial,sans-serif;max-width:600px;border:1px solid #dceae6;border-radius:10px;overflow:hidden;">
  <div style="background:#0b4f55;color:#ffffff;padding:14px 18px;">
    <strong style="font-size:15px;">[patchmon] Peringatan CVE {{severity}} (CVSS {{cvss_score}})</strong>
  </div>
  <div style="padding:16px 18px;color:#0d2b2f;font-size:13.5px;line-height:1.55;">
    <p style="margin:0 0 10px;">Ditemukan kerentanan pada <strong>{{server_name}}</strong> &rarr; <strong>{{instance_name}}</strong>:</p>
    <table style="width:100%;border-collapse:collapse;font-size:13px;margin-bottom:12px;">
      <tr><td style="padding:6px 0;color:#5a7478;width:130px;">Kode CVE</td><td><strong>{{cve_id}}</strong></td></tr>
      <tr><td style="padding:6px 0;color:#5a7478;">Severity &amp; Skor</td><td><strong style="color:#c93b3b;">{{severity}} · CVSS {{cvss_score}}</strong></td></tr>
      <tr><td style="padding:6px 0;color:#5a7478;">Paket / Program</td><td><code>{{package}}</code></td></tr>
      <tr><td style="padding:6px 0;color:#5a7478;">Status Patch</td><td><strong>{{patch_status}}</strong></td></tr>
      <tr><td style="padding:6px 0;color:#5a7478;vertical-align:top;">Langkah Mitigasi</td><td><div style="background:#f4f8f7;border:1px solid #d5e2df;border-radius:6px;padding:6px 9px;font-family:Consolas,monospace;font-size:12px;color:#0b4f55;word-break:break-word;">{{mitigation}}</div></td></tr>
    </table>
    <a href="{{source_url}}" style="display:inline-block;background:#0b4f55;color:#ffffff;padding:8px 14px;border-radius:7px;text-decoration:none;font-weight:600;">Buka Sumber Resmi &nearr;</a>
    <p style="margin:14px 0 0;font-size:11.5px;color:#688387;">Dipindai oleh PC Admin pada {{scan_time}}</p>
  </div>
</div>"""


DEFAULT_TELEGRAM_HTML_TEMPLATE = """<b>[patchmon] {{severity}} · CVSS {{cvss_score}}</b>
Server: <b>{{server_name}}</b>
Layanan: <b>{{instance_name}}</b>
CVE: <code>{{cve_id}}</code>
Paket: <code>{{package}}</code>
Status: <b>{{patch_status}}</b>
Mitigasi: <code>{{mitigation}}</code>
Sumber Resmi: <a href="{{source_url}}">Lihat Pengumuman Vendor</a>
<i>Dicek PC Admin: {{scan_time}}</i>"""


TEMPLATE_VARIABLES = (
    "{{server_name}}",
    "{{instance_name}}",
    "{{cve_id}}",
    "{{severity}}",
    "{{cvss_score}}",
    "{{package}}",
    "{{patch_status}}",
    "{{mitigation}}",
    "{{source_url}}",
    "{{scan_time}}",
)


def render_notification_template(template_str: str, context: Mapping[str, str], *, is_telegram: bool = False) -> str:
    """Safely substitute {{variable}} placeholders with HTML-escaped values."""
    out = template_str
    for key, raw_val in context.items():
        token = key if key.startswith("{{") else f"{{{{{key}}}}}"
        safe_val = html.escape(str(raw_val or ""), quote=not is_telegram)
        out = out.replace(token, safe_val)
    return out


_SEV_BADGE_STYLES = {
    "CRITICAL": ("#fde8e8", "#b42318"),
    "HIGH": ("#fef3c7", "#b45309"),
    "MEDIUM": ("#e0f2fe", "#0369a1"),
    "LOW": ("#f1f5f9", "#475569"),
}


def render_multi_digest_email_html(
    hostname: str,
    sorted_items: Sequence[Mapping[str, Any]],
    shown_items: Sequence[Mapping[str, Any]],
    extra_count: int,
    scan_time: str,
) -> str:
    """Render an email-safe HTML table digest when a scan emits >1 alert item."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for it in sorted_items:
        sev = str(it.get("severity") or "LOW").upper()
        counts[sev if sev in counts else "LOW"] += 1

    pills_html = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if counts[sev] > 0:
            bg, fg = _SEV_BADGE_STYLES[sev]
            pills_html.append(
                f'<span style="display:inline-block;padding:3px 9px;border-radius:99px;'
                f'background:{bg};color:{fg};font-weight:700;margin-right:6px;">{counts[sev]} {sev}</span>'
            )

    rows_html = []
    for it in shown_items:
        sev = str(it.get("severity") or "LOW").upper()
        bg, fg = _SEV_BADGE_STYLES.get(sev, _SEV_BADGE_STYLES["LOW"])
        cvss = str(it.get("cvss_score") or "").strip()
        sev_label = f"{sev} {cvss}" if cvss and cvss != "-" else sev
        app_name = html.escape(str(it.get("instance_name") or "Sistem OS"))
        pkg = html.escape(str(it.get("package_name") or it.get("title") or "-"))
        cve = html.escape(str(it.get("cve_id") or it.get("title") or "-"))
        detail = html.escape(str(it.get("detail") or "-"))
        status_label = str(it.get("patch_status_label") or "").strip()
        has_patch_raw = it.get("has_patch")
        if has_patch_raw is None:
            low_sl = status_label.lower()
            has_patch = "sudah ada patch" in low_sl or "patch rilis" in low_sl
        else:
            has_patch = bool(has_patch_raw)
        badge_bg, badge_fg = ("#dcfce7", "#166534") if has_patch else ("#fef3c7", "#92400e")
        status_html = (
            f'<div style="margin-top:4px;"><span style="display:inline-block;padding:2px 7px;border-radius:6px;'
            f'background:{badge_bg};color:{badge_fg};font-weight:700;font-size:11px;">{html.escape(status_label)}</span></div>'
            if status_label
            else f'<span style="color:#5a7478;font-size:12px;">{detail}</span>'
        )
        mit_raw = str(it.get("mitigation") or "").strip()
        mit_html = (
            '<div style="margin-top:5px;padding:5px 8px;border-radius:6px;background:#f4f8f7;'
            'border:1px solid #dce7e4;font-size:11.5px;color:#0d2b2f;">'
            '<span style="color:#5a7478;font-weight:600;">Mitigasi:</span> '
            f'<code style="font-size:11.5px;color:#0b4f55;word-break:break-word;">{html.escape(mit_raw)}</code>'
            "</div>"
            if mit_raw
            else ""
        )
        raw_url = str(it.get("url") or "").strip()
        ref_html = (
            f'<a href="{html.escape(raw_url)}" style="color:#0b4f55;font-weight:600;text-decoration:none;">Sumber ↗</a>'
            if raw_url.startswith(("http://", "https://"))
            else "&mdash;"
        )
        rows_html.append(
            '<tr style="border-bottom:1px solid #edf3f1;">'
            f'<td style="padding:10px 6px;vertical-align:top;"><span style="display:inline-block;padding:2px 7px;border-radius:6px;background:{bg};color:{fg};font-weight:700;font-size:11px;">{html.escape(sev_label)}</span></td>'
            f'<td style="padding:10px 6px;vertical-align:top;"><strong>{app_name}</strong><br><code style="font-size:12px;color:#0b4f55;">{pkg}</code></td>'
            f'<td style="padding:10px 6px;vertical-align:top;"><strong>{cve}</strong>{status_html}{mit_html}</td>'
            f'<td style="padding:10px 6px;vertical-align:top;text-align:right;">{ref_html}</td>'
            "</tr>"
        )

    extra_html = ""
    if extra_count > 0:
        extra_html = (
            '<div style="margin-top:14px;padding:10px 12px;border-radius:8px;background:#f4f8f7;border:1px solid #dbe7e4;font-size:12.5px;color:#39585c;">'
            f'<strong>&hellip; dan {extra_count} temuan lainnya.</strong> Buka dashboard PatchMon via SSH tunnel (<code>patchmon</code>) untuk detail lengkap &amp; perintah perbaikan.'
            "</div>"
        )

    safe_host = html.escape(hostname)
    safe_time = html.escape(scan_time)
    return (
        '<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px;background:#ffffff;border:1px solid #d5e2df;border-radius:12px;overflow:hidden;">'
        '<div style="background:#0b4f55;color:#ffffff;padding:16px 20px;">'
        '<div style="font-size:12px;opacity:0.85;margin-bottom:4px;">[patchmon] Ringkasan Peringatan Keamanan</div>'
        f'<div style="font-size:17px;font-weight:700;">{safe_host}: {len(sorted_items)} temuan baru perlu perhatian</div>'
        f'<div style="font-size:12px;opacity:0.9;margin-top:4px;">Waktu scan: {safe_time} &middot; Menampilkan {len(shown_items)} prioritas tertinggi</div>'
        "</div>"
        f'<div style="padding:12px 20px;background:#f7fbfa;border-bottom:1px solid #e2ece9;font-size:12.5px;">{"".join(pills_html)}</div>'
        '<div style="padding:14px 20px;">'
        '<table style="width:100%;border-collapse:collapse;font-size:13px;">'
        '<thead><tr style="text-align:left;color:#5a7478;font-size:11.5px;border-bottom:2px solid #e2ece9;">'
        '<th style="padding:8px 6px;">Dampak</th><th style="padding:8px 6px;">Aplikasi &amp; Paket</th><th style="padding:8px 6px;">CVE, Status &amp; Mitigasi</th><th style="padding:8px 6px;text-align:right;">Referensi</th>'
        "</tr></thead>"
        f'<tbody>{"".join(rows_html)}</tbody>'
        "</table>"
        f"{extra_html}"
        "</div>"
        "</div>"
    )
