"""Upstream authoritative security advisory clients for container binary runtimes (PHP, Nginx, Node.js, Go)."""

from __future__ import annotations

import html
import json
import re
from typing import Any, Optional

from packaging.version import InvalidVersion, Version

from patchmon.feeds.http_client import CachedFeedFetcher


_VER_RE = re.compile(r"^v?(\d+(?:\.\d+){0,3})")


def _parse_ver(raw: str) -> Optional[Version]:
    m = _VER_RE.match(str(raw or "").strip())
    if not m:
        return None
    try:
        return Version(m.group(1))
    except InvalidVersion:
        return None


def version_in_ghsa_range(installed: str, range_expr: str) -> bool:
    """Evaluate comma-separated GitHub Advisory version clauses (e.g. '>= 8.3.0, < 8.3.38')."""
    v = _parse_ver(installed)
    if v is None or not range_expr or not range_expr.strip():
        return False
    for clause in range_expr.split(","):
        tok = clause.strip()
        if not tok:
            continue
        m = re.match(r"^(>=|<=|>|<|==|=)\s*v?([0-9][0-9A-Za-z.\-]*)$", tok)
        if not m:
            return False
        op = m.group(1)
        rhs = _parse_ver(m.group(2))
        if rhs is None:
            return False
        if op == ">=" and not (v >= rhs):
            return False
        if op == "<=" and not (v <= rhs):
            return False
        if op == ">" and not (v > rhs):
            return False
        if op == "<" and not (v < rhs):
            return False
        if op in {"=", "=="} and not (v == rhs):
            return False
    return True


def _version_in_node_clause(v: Version, clause: str) -> bool:
    """Evaluate a space-separated Node.js Security WG clause (e.g. '18.x', '^20.11.0', '>=18 <18.20.1')."""
    tokens = [t.strip() for t in clause.split() if t.strip()]
    if not tokens:
        return False
    for tok in tokens:
        low = tok.lower()
        if low.endswith(".x"):
            prefix = low[:-2]
            if prefix.isdigit():
                major = int(prefix)
                if v.major != major:
                    return False
                continue
            parts = prefix.split(".")
            if len(parts) == 2 and all(p.isdigit() for p in parts):
                if (v.major, v.minor) != (int(parts[0]), int(parts[1])):
                    return False
                continue
        if tok.startswith("^"):
            base = _parse_ver(tok[1:])
            if base is None or v < base or v.major != base.major:
                return False
            continue
        m = re.match(r"^(>=|<=|>|<|==|=)?\s*v?([0-9][0-9A-Za-z.\-]*)$", tok)
        if not m:
            return False
        op = m.group(1) or "="
        rhs = _parse_ver(m.group(2))
        if rhs is None:
            return False
        if op == ">=" and not (v >= rhs):
            return False
        if op == "<=" and not (v <= rhs):
            return False
        if op == ">" and not (v > rhs):
            return False
        if op == "<" and not (v < rhs):
            return False
        if op in {"=", "=="} and not (v == rhs):
            return False
    return True


def version_in_node_range(installed: str, vulnerable_expr: str) -> bool:
    """Evaluate Node.js Security WG '||' delimited range expressions."""
    v = _parse_ver(installed)
    if v is None or not vulnerable_expr:
        return False
    return any(_version_in_node_clause(v, alt) for alt in vulnerable_expr.split("||") if alt.strip())


def _php_advisory_is_applicable(adv: dict[str, Any], installed_version: str, location_hint: str = "") -> bool:
    """Filter out Windows-only, PHP 8+ JIT, and non-matching SAPI (FPM/Apache/CGI) false positives on Linux containers."""
    summary = str(adv.get("summary") or "").lower()
    desc = str(adv.get("description") or "").lower()
    text = f"{summary} {desc[:700]}"
    if any(tok in text for tok in ("on windows", "for windows", "windows only", "windows-only", "windows iis", "bypass of best-fit")):
        return False
    if str(installed_version or "").startswith("7.") and re.search(r"\bjit\b", summary):
        return False
    hint = (location_hint or "").lower()
    if "-cli" in hint and "-fpm" not in hint and "-apache" not in hint:
        if any(sapi in summary for sapi in ("php-fpm", "php apache module", "apache2handler", "php-cgi")):
            return False
    return True


def parse_php_ghsa_advisories(
    advisories: list[dict[str, Any]],
    installed_version: str,
    location_hint: str = "",
) -> list[dict[str, Any]]:
    """Filter php/php-src GitHub Security Advisories matching exact PHP version ranges."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for adv in advisories:
        if not isinstance(adv, dict) or adv.get("withdrawn_at"):
            continue
        if not _php_advisory_is_applicable(adv, installed_version, location_hint=location_hint):
            continue
        cve_id = str(adv.get("cve_id") or "").strip().upper()
        ghsa_id = str(adv.get("ghsa_id") or "").strip()
        vuln_id = cve_id or ghsa_id
        if not vuln_id or vuln_id in seen:
            continue

        matched_vulns = []
        fixed_candidates: list[str] = []
        for entry in adv.get("vulnerabilities") or []:
            rng = str(entry.get("vulnerable_version_range") or "").strip()
            if rng and version_in_ghsa_range(installed_version, rng):
                matched_vulns.append(entry)
                patched = str(entry.get("patched_versions") or "").strip()
                if patched and patched.lower() != "none":
                    fixed_candidates.append(patched)
        if not matched_vulns:
            continue

        seen.add(vuln_id)
        cvss_sevs = adv.get("cvss_severities") or {}
        cvss3 = cvss_sevs.get("cvss_v3") or {}
        cvss4 = cvss_sevs.get("cvss_v4") or {}
        cvss_legacy = adv.get("cvss") or {}
        cvss_score = (
            cvss3.get("score")
            if cvss3.get("score") is not None
            else (cvss4.get("score") if cvss4.get("score") is not None else cvss_legacy.get("score"))
        )
        cvss_vector = cvss3.get("vector_string") or cvss4.get("vector_string") or cvss_legacy.get("vector_string")
        cvss_ver = "3.1" if cvss3.get("vector_string") or str(cvss_vector or "").startswith("CVSS:3.") else (
            "4.0" if cvss4.get("vector_string") or str(cvss_vector or "").startswith("CVSS:4.") else None
        )
        cwe_ids = sorted({str(c) for c in (adv.get("cwe_ids") or []) if str(c).startswith("CWE-")})
        html_url = str(adv.get("html_url") or "")
        refs = [{"label": "GitHub Advisory (php/php-src)", "type": "advisory", "url": html_url}] if html_url else []

        inst_v = _parse_ver(installed_version)
        same_branch_fix = next(
            (fx for fx in fixed_candidates if (fv := _parse_ver(fx)) and inst_v and (fv.major, fv.minor) == (inst_v.major, inst_v.minor)),
            None,
        )
        fixed_ver = same_branch_fix or (fixed_candidates[0] if fixed_candidates else None)

        out.append(
            {
                "vuln_id": vuln_id,
                "aliases": [ghsa_id] if cve_id and ghsa_id else [],
                "severity": str(adv.get("severity") or "UNKNOWN").upper(),
                "summary": adv.get("summary") or "",
                "description": adv.get("description") or adv.get("summary") or "",
                "cvss_score": float(cvss_score) if cvss_score is not None else None,
                "cvss_version": cvss_ver,
                "cvss_vector": cvss_vector,
                "cwe_ids": cwe_ids,
                "published_at": adv.get("published_at"),
                "modified_at": adv.get("updated_at"),
                "fixed_version": fixed_ver,
                "url": html_url,
                "references": refs,
            }
        )
    return out


def parse_nginx_security_html(raw_html: str, installed_version: str) -> list[dict[str, Any]]:
    """Parse https://nginx.org/en/security_advisories.html and match installed_version."""
    v = _parse_ver(installed_version)
    if v is None or not raw_html:
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for block in re.findall(r"<li>\s*<p>([\s\S]*?)</p>\s*</li>", raw_html, re.IGNORECASE):
        cves = re.findall(r"\bCVE-\d{4}-\d{4,}\b", block)
        if not cves:
            continue
        vuln_id = cves[0].upper()
        if vuln_id in seen:
            continue

        text_plain = html.unescape(re.sub(r"<[^>]+>", "\n", block))
        lines = [ln.strip() for ln in text_plain.splitlines() if ln.strip()]
        summary = lines[0] if lines else f"Nginx vulnerability {vuln_id}"

        vuln_match = re.search(r"(?im)^Vulnerable:\s*([^\n]+)", text_plain)
        if not vuln_match:
            continue
        is_vuln = False
        for seg in vuln_match.group(1).split(","):
            seg = seg.strip()
            m_rng = re.match(r"v?(\d+\.\d+\.\d+)\s*-\s*v?(\d+\.\d+\.\d+)", seg)
            if m_rng:
                lo, hi = _parse_ver(m_rng.group(1)), _parse_ver(m_rng.group(2))
                if lo and hi and lo <= v <= hi:
                    is_vuln = True
                    break
            else:
                single = _parse_ver(seg)
                if single and v == single:
                    is_vuln = True
                    break
        if not is_vuln:
            continue

        not_vuln_match = re.search(r"Not vulnerable:\s*([^\n]+)", text_plain, re.IGNORECASE)
        fixes: list[str] = []
        if not_vuln_match:
            for seg in not_vuln_match.group(1).split(","):
                seg = seg.strip()
                m_plus = re.match(r"v?(\d+\.\d+\.\d+)\+", seg)
                if m_plus:
                    fv = _parse_ver(m_plus.group(1))
                    if fv:
                        fixes.append(str(fv))
                        if v >= fv and (v.major, v.minor) == (fv.major, fv.minor):
                            is_vuln = False
                            break
        if not is_vuln:
            continue

        seen.add(vuln_id)
        adv_urls = re.findall(r'href="(https?://[^"]+)"', block)
        adv_url = adv_urls[0] if adv_urls else "https://nginx.org/en/security_advisories.html"
        refs = [{"label": "Nginx Security Advisory", "type": "advisory", "url": u} for u in adv_urls[:4]]
        out.append(
            {
                "vuln_id": vuln_id,
                "aliases": cves[1:],
                "severity": "HIGH",
                "summary": summary,
                "description": f"{summary} (nginx.org Security Advisories)",
                "cvss_score": None,
                "cvss_version": None,
                "cvss_vector": None,
                "cwe_ids": [],
                "fixed_version": fixes[0] if fixes else None,
                "url": adv_url,
                "references": refs,
            }
        )
    return out


def parse_nodejs_secwg_advisories(index_doc: Any, installed_version: str) -> list[dict[str, Any]]:
    """Parse nodejs/security-wg core index.json and match installed_version."""
    entries = list(index_doc.values()) if isinstance(index_doc, dict) else (index_doc if isinstance(index_doc, list) else [])
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        vuln_rng = str(item.get("vulnerable") or "").strip()
        if not vuln_rng or not version_in_node_range(installed_version, vuln_rng):
            continue
        cves = [str(c).upper() for c in (item.get("cve") or []) if str(c).upper().startswith("CVE-")]
        if not cves:
            continue
        vuln_id = cves[0]
        if vuln_id in seen:
            continue
        seen.add(vuln_id)
        sev = str(item.get("severity") or "HIGH").upper()
        if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            sev = "MEDIUM"
        ref_url = str(item.get("ref") or "").strip()
        out.append(
            {
                "vuln_id": vuln_id,
                "aliases": cves[1:],
                "severity": sev,
                "summary": item.get("description") or f"Node.js core vulnerability {vuln_id}",
                "description": item.get("overview") or item.get("description") or "",
                "cvss_score": None,
                "cvss_version": None,
                "cvss_vector": None,
                "cwe_ids": [],
                "fixed_version": str(item.get("patched") or "").strip() or None,
                "url": ref_url or f"https://nvd.nist.gov/vuln/detail/{vuln_id}",
                "references": [{"label": "Node.js Security Release", "type": "advisory", "url": ref_url}] if ref_url else [],
            }
        )
    return out


class UpstreamRuntimeFeed:
    """Cached upstream official advisory fetcher for PHP, Nginx, Node.js, and Go core runtimes."""

    def __init__(
        self,
        fetcher: CachedFeedFetcher,
        php_ghsa_url: str = "https://api.github.com/repos/php/php-src/security-advisories?per_page=100",
        nginx_adv_url: str = "https://nginx.org/en/security_advisories.html",
        nodejs_secwg_url: str = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json",
        osv_api_base_url: str = "https://api.osv.dev/v1",
    ) -> None:
        self.fetcher = fetcher
        self.php_ghsa_url = php_ghsa_url
        self.nginx_adv_url = nginx_adv_url
        self.nodejs_secwg_url = nodejs_secwg_url
        self.osv_api_base_url = osv_api_base_url.rstrip("/")

    async def fetch_php_advisories(self, installed_version: str, location_hint: str = "") -> list[dict[str, Any]]:
        path, res = await self.fetcher.fetch_to_file(
            feed_name="github_php_advisories",
            url=self.php_ghsa_url,
            cache_filename="upstream_php_ghsa.json",
        )
        if not path or res.last_status == "error":
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            return parse_php_ghsa_advisories(
                data if isinstance(data, list) else [],
                installed_version,
                location_hint=location_hint,
            )
        except Exception:
            return []

    async def fetch_nginx_advisories(self, installed_version: str) -> list[dict[str, Any]]:
        path, res = await self.fetcher.fetch_to_file(
            feed_name="nginx_advisories",
            url=self.nginx_adv_url,
            cache_filename="upstream_nginx_advisories.html",
        )
        if not path or res.last_status == "error":
            return []
        try:
            return parse_nginx_security_html(path.read_text(encoding="utf-8", errors="replace"), installed_version)
        except Exception:
            return []

    async def fetch_nodejs_advisories(self, installed_version: str) -> list[dict[str, Any]]:
        path, res = await self.fetcher.fetch_to_file(
            feed_name="nodejs_secwg",
            url=self.nodejs_secwg_url,
            cache_filename="upstream_nodejs_secwg.json",
        )
        if not path or res.last_status == "error":
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            return parse_nodejs_secwg_advisories(data, installed_version)
        except Exception:
            return []

    async def fetch_go_stdlib_advisories(self, installed_version: str) -> list[dict[str, Any]]:
        ver = str(installed_version or "").strip()
        if not ver:
            return []
        go_ver = ver if ver.startswith("go") else f"go{ver}"
        try:
            async with self.fetcher.build_client() as client:
                resp = await client.post(
                    f"{self.osv_api_base_url}/query",
                    json={"package": {"name": "stdlib", "ecosystem": "Go"}, "version": go_ver},
                )
                if resp.status_code >= 400:
                    return []
                from patchmon.feeds.osv_client import parse_osv_vuln

                out: list[dict[str, Any]] = []
                for vdoc in resp.json().get("vulns") or []:
                    parsed = parse_osv_vuln(vdoc, "Go", go_ver)
                    if parsed.get("vuln_id"):
                        out.append(parsed)
                return out
        except Exception:
            return []
