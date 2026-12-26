"""Canonical Ubuntu CVE OVAL & Security API client."""

from __future__ import annotations

import bz2
import re
from pathlib import Path
from typing import Any, Optional

from defusedxml import ElementTree as ET

from patchmon.feeds.http_client import CachedFeedFetcher
from patchmon.models import FeedSyncResult


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _map_ubuntu_severity(priority: str) -> str:
    p = (priority or "").strip().lower()
    if p == "critical":
        return "CRITICAL"
    if p == "high":
        return "HIGH"
    if p == "medium":
        return "MEDIUM"
    if p in {"low", "negligible"}:
        return "LOW"
    return "UNKNOWN"


def _classify_ubuntu_comment(comment: str) -> tuple[str, Optional[str]]:
    """Interpret OVAL criterion comment to determine Ubuntu patch status."""
    c_l = comment.lower()
    if "has been fixed" in c_l:
        return "fixed", None
    if "might be affected" in c_l or "may be affected" in c_l or "needs triage" in c_l or "being evaluated" in c_l:
        return "needs-triage", comment
    if "needs fixing" in c_l or "is affected" in c_l:
        if "pending" in c_l:
            return "pending", comment
        return "needed", comment
    if "deferred" in c_l:
        return "deferred", comment
    if "ignored" in c_l or "out of standard support" in c_l:
        return "ignored", comment
    if "needs triage" in c_l or "being evaluated" in c_l:
        return "needs-triage", comment
    return "unknown", comment


def _strip_arch(name: str) -> str:
    return name.split(":", 1)[0].strip() if ":" in name else name.strip()


def _normalize_arch(arch: Optional[str]) -> str:
    a = (arch or "").strip().lower()
    if a in {"amd64", "x86_64", "x64"}:
        return "x86_64"
    if a in {"arm64", "aarch64"}:
        return "aarch64"
    return a


def _infer_cvss_version(vector: Optional[str]) -> Optional[str]:
    if not vector:
        return None
    m = re.match(r"^CVSS:(\d+\.\d+)/", vector.strip(), re.IGNORECASE)
    return m.group(1) if m else None


def parse_ubuntu_cve_oval_xml(
    xml_bytes: bytes,
    target_packages: Optional[set[str]] = None,
    running_kernel: Optional[str] = None,
    running_arch: Optional[str] = None,
) -> tuple[dict[str, list[dict[str, Any]]], int]:
    """Parse Canonical CVE OVAL XML bytes into package-indexed vulnerability entries."""
    root = ET.fromstring(xml_bytes)
    normalized_targets: Optional[set[str]] = (
        {_strip_arch(p) for p in target_packages if p} if target_packages is not None else None
    )

    variables_map = {
        elem.attrib["id"]: [value.text.strip() for value in elem if _local_tag(value.tag) == "value" and value.text]
        for elem in root.iter()
        if _local_tag(elem.tag) == "constant_variable" and elem.attrib.get("id")
    }
    objects_map: dict[str, list[str]] = {}
    states_map: dict[str, Optional[str]] = {}
    tests_map: dict[str, tuple[Optional[str], Optional[str], str]] = {}
    uname_states_map: dict[str, tuple[str, str]] = {}
    uname_tests_map: dict[str, tuple[Optional[str], str]] = {}

    for elem in root.iter():
        tag = _local_tag(elem.tag)
        if tag == "dpkginfo_object":
            oid = elem.attrib.get("id", "")
            names: list[str] = []
            for child in elem:
                if _local_tag(child.tag) == "name":
                    name = child.text.strip() if child.text else ""
                    var_ref = child.attrib.get("var_ref")
                    if var_ref:
                        names.extend(variables_map.get(var_ref, []))
                    elif name:
                        names.append(name)
            if oid and names:
                objects_map[oid] = names
        elif tag == "dpkginfo_state":
            sid = elem.attrib.get("id", "")
            evr_val: Optional[str] = None
            for child in elem:
                if _local_tag(child.tag) == "evr" and child.text:
                    evr_val = child.text.strip()
            if sid:
                states_map[sid] = evr_val
        elif tag == "dpkginfo_test":
            tid = elem.attrib.get("id", "")
            comment = elem.attrib.get("comment", "")
            obj_ref: Optional[str] = None
            state_ref: Optional[str] = None
            for child in elem:
                ctag = _local_tag(child.tag)
                if ctag == "object":
                    obj_ref = child.attrib.get("object_ref")
                elif ctag == "state":
                    state_ref = child.attrib.get("state_ref")
            if tid:
                tests_map[tid] = (obj_ref, state_ref, comment)
        elif tag == "uname_state":
            sid = elem.attrib.get("id", "")
            os_rel_pat = ""
            machine_cls = ""
            for child in elem:
                ctag = _local_tag(child.tag)
                if ctag == "os_release" and child.text:
                    os_rel_pat = child.text.strip()
                elif ctag == "machine_class" and child.text:
                    machine_cls = child.text.strip()
            if sid:
                uname_states_map[sid] = (os_rel_pat, machine_cls)
        elif tag == "uname_test":
            tid = elem.attrib.get("id", "")
            comment = elem.attrib.get("comment", "")
            state_ref = None
            for child in elem:
                if _local_tag(child.tag) == "state":
                    state_ref = child.attrib.get("state_ref")
            if tid:
                uname_tests_map[tid] = (state_ref, comment)

    norm_running_arch = _normalize_arch(running_arch)
    kernel_parts = running_kernel.lower().split("-") if running_kernel else []
    kernel_version = ".".join(kernel_parts[0].split(".")[:2]) if kernel_parts else ""
    kernel_suffix = "-".join(kernel_parts[1:])
    if kernel_suffix and kernel_suffix.split("-", 1)[0].isdigit():
        kernel_suffix = kernel_suffix.split("-", 1)[1] if "-" in kernel_suffix else ""
    kernel_flavor = kernel_suffix

    def _is_running_kernel_criterion(comment: str) -> bool:
        c_l = comment.lower()
        return "kernel" in c_l and "running" in c_l

    kernel_package_names = set()
    if running_kernel and normalized_targets is not None:
        kernel_package_names = {
            name for name in normalized_targets
            if name in {f"linux-image-{running_kernel}", f"linux-image-unsigned-{running_kernel}"}
        }

    def _is_kernel_status_criterion(comment: str) -> bool:
        return bool(re.search(r"'linux(?:-[^']+)?'\s+kernel in\s+", comment, re.IGNORECASE)) and any(
            phrase in comment.lower()
            for phrase in ("was vulnerable", "is affected", "needs fixing", "might be affected", "may be affected", "deferred", "ignored")
        )

    def _matches_running_flavor(comment: str) -> bool:
        if not running_kernel:
            return True
        match = re.search(r"kernel '([^']+)' running", comment, re.IGNORECASE)
        if not match:
            return True
        required = match.group(1).lower()
        if required == "linux":
            return kernel_flavor in {"generic", "lowlatency"}
        required = required.removeprefix("linux-")
        flavor, version = required, ""
        version_match = re.fullmatch(r"(.+?)-(\d+\.\d+)", required)
        if version_match:
            flavor, version = version_match.groups()
        if kernel_flavor in {"generic", "lowlatency"} and flavor == "hwe":
            return bool(version and kernel_version == version)
        return kernel_flavor == flavor and (not version or kernel_version == version)

    def _matches_uname_test(tref: str, crit_comment: str) -> bool:
        if tref in uname_tests_map:
            sref, test_comment = uname_tests_map[tref]
            os_rel_pat, machine_cls = uname_states_map.get(sref or "", ("", ""))
            if machine_cls and norm_running_arch and _normalize_arch(machine_cls) != norm_running_arch:
                return False
            if os_rel_pat and running_kernel:
                try:
                    return bool(re.search(os_rel_pat, running_kernel))
                except re.error:
                    pass
            return _matches_running_flavor(crit_comment or test_comment)
        return _matches_running_flavor(crit_comment)

    matches: dict[str, list[dict[str, Any]]] = {}
    total_defs = 0

    for def_elem in root.iter():
        if _local_tag(def_elem.tag) != "definition":
            continue
        if def_elem.attrib.get("class") != "vulnerability":
            continue
        total_defs += 1

        cve_id = ""
        title = ""
        description = ""
        severity = "UNKNOWN"
        vendor_priority: Optional[str] = None
        cvss_score: Optional[float] = None
        cvss_vector: Optional[str] = None
        cvss_version: Optional[str] = None
        usn_ids: list[str] = []
        vendor_url = ""
        public_date: Optional[str] = None
        criteria_elem = None

        for child in def_elem:
            ctag = _local_tag(child.tag)
            if ctag == "metadata":
                for mchild in child:
                    mtag = _local_tag(mchild.tag)
                    if mtag == "title" and mchild.text:
                        title = mchild.text.strip()
                    elif mtag == "description" and mchild.text:
                        description = mchild.text.strip()
                    elif mtag == "reference" and mchild.attrib.get("source") == "CVE":
                        cve_id = mchild.attrib.get("ref_id", "")
                        if not vendor_url:
                            vendor_url = mchild.attrib.get("ref_url", "")
                    elif mtag == "advisory":
                        for achild in mchild:
                            atag = _local_tag(achild.tag)
                            if atag == "severity" and achild.text:
                                severity = _map_ubuntu_severity(achild.text)
                            elif atag == "public_date" and achild.text:
                                public_date = achild.text.strip()
                            elif atag == "cve":
                                prio = (achild.attrib.get("priority") or "").strip().lower()
                                if prio:
                                    vendor_priority = prio
                                    if severity == "UNKNOWN":
                                        severity = _map_ubuntu_severity(prio)
                                href = (achild.attrib.get("href") or "").strip()
                                if href:
                                    vendor_url = href
                                raw_score = achild.attrib.get("cvss_score")
                                if raw_score is not None:
                                    try:
                                        cvss_score = float(raw_score)
                                    except ValueError:
                                        pass
                                raw_vec = (achild.attrib.get("cvss_vector") or "").strip()
                                if raw_vec:
                                    cvss_vector = raw_vec
                                    cvss_version = _infer_cvss_version(raw_vec)
                                raw_usns = (achild.attrib.get("usns") or "").strip()
                                if raw_usns:
                                    for tok in raw_usns.split(","):
                                        u = tok.strip()
                                        if u:
                                            uid = u.upper() if u.upper().startswith("USN-") else f"USN-{u}"
                                            if uid not in usn_ids:
                                                usn_ids.append(uid)
            elif ctag == "criteria":
                criteria_elem = child

        if not cve_id:
            m = re.search(r"(CVE-\d{4}-\d{4,})", title, re.IGNORECASE)
            if m:
                cve_id = m.group(1)
        cve_match = re.search(r"CVE-\d{4}-\d{4,}", cve_id, re.IGNORECASE)
        if not cve_match:
            continue
        cve_id = cve_match.group(0).upper()
        if not vendor_url or "cve.org" in vendor_url.lower():
            vendor_url = f"https://ubuntu.com/security/{cve_id}"

        def selected_refs(criteria: Any) -> tuple[bool, list[tuple[str, str, bool]]]:
            """Resolve package-relevant refs while preserving AND/OR applicability and standalone uname_test."""
            tag = _local_tag(criteria.tag)
            if tag == "criterion":
                tref = criteria.attrib.get("test_ref", "")
                crit_comment = criteria.attrib.get("comment", "")
                test_info = tests_map.get(tref)
                if not test_info:
                    if tref in uname_tests_map or _is_running_kernel_criterion(crit_comment):
                        matched = _matches_uname_test(tref, crit_comment)
                        return matched, [(tref, crit_comment, True)] if matched else []
                    if _is_kernel_status_criterion(crit_comment):
                        return True, [(tref, crit_comment, False)]
                    return True, []
                pkg_names = objects_map.get(test_info[0] or "", [])
                relevant = normalized_targets is None or any(_strip_arch(p) in normalized_targets for p in pkg_names)
                if _is_running_kernel_criterion(crit_comment) and not _matches_uname_test(tref, crit_comment):
                    relevant = False
                return relevant, [(tref, crit_comment, False)] if relevant else []
            if tag != "criteria":
                return True, []

            child_results = [selected_refs(child) for child in criteria if _local_tag(child.tag) in {"criteria", "criterion"}]
            if not child_results:
                return True, []
            if criteria.attrib.get("operator", "AND").upper() == "AND":
                applicable = all(ok for ok, _ in child_results)
                if not applicable:
                    return False, []
                all_refs = [ref for _, branch_refs in child_results for ref in branch_refs]
                non_uname_refs = [ref for ref in all_refs if not ref[2]]
                return True, non_uname_refs if non_uname_refs else all_refs
            applicable_results = [(ok, refs) for ok, refs in child_results if ok]
            refs: list[tuple[str, str, bool]] = []
            seen: set[tuple[str, bool]] = set()
            for _, branch_refs in applicable_results:
                for ref in branch_refs:
                    key = (ref[0], ref[2])
                    if key not in seen:
                        seen.add(key)
                        refs.append(ref)
            return bool(applicable_results), refs

        _, test_refs = selected_refs(criteria_elem) if criteria_elem is not None else (False, [])
        unique_refs: dict[tuple[str, bool], str] = {}
        for tref, comment, is_uname_only in test_refs:
            unique_refs.setdefault((tref, is_uname_only), comment)
        for (tref, is_uname_only), crit_comment in unique_refs.items():
            test_info = tests_map.get(tref)
            if not test_info:
                if is_uname_only:
                    if not kernel_package_names:
                        continue
                    prio = vendor_priority or severity.lower()
                    if prio in {"negligible", "low"}:
                        status_raw = "deferred"
                        status_note = (
                            f"Kernel aktif ({running_kernel}) tercatat pada Canonical OVAL "
                            f"berprioritas {prio} (deferred/low) tanpa patch aktif."
                        )
                    elif prio == "medium":
                        status_raw = "needs-triage"
                        status_note = (
                            f"Kernel aktif ({running_kernel}) tercatat pada Canonical OVAL "
                            f"berprioritas medium tanpa versi perbaikan terpublikasi."
                        )
                    else:
                        status_raw = "needed"
                        status_note = (
                            f"Kernel aktif ({running_kernel}) terdampak di Canonical OVAL "
                            f"tanpa versi perbaikan (unpatched; priority: {prio})."
                        )
                    for pkg_name in kernel_package_names:
                        matches.setdefault(pkg_name, []).append(
                            {
                                "vuln_id": cve_id,
                                "package_name": pkg_name,
                                "description": description or title,
                                "severity": severity,
                                "vendor_priority": vendor_priority,
                                "cvss_score": cvss_score,
                                "cvss_vector": cvss_vector,
                                "cvss_version": cvss_version,
                                "status": status_raw,
                                "fixed_version": None,
                                "usns": list(usn_ids),
                                "status_note": status_note,
                                "published_at": public_date,
                                "vendor_url": vendor_url,
                            }
                        )
                    continue
                if not _is_kernel_status_criterion(crit_comment) or not kernel_package_names:
                    continue
                comment = crit_comment
                status_raw, status_note = _classify_ubuntu_comment(comment)
                if vendor_priority == "negligible" and status_raw == "needs-triage":
                    status_raw = "ignored"
                fixed_match = re.search(r"\(note:\s*'([^']+)'\)", comment, re.IGNORECASE)
                fixed_ver = fixed_match.group(1) if fixed_match else None
                for pkg_name in kernel_package_names:
                    matches.setdefault(pkg_name, []).append(
                        {
                            "vuln_id": cve_id,
                            "package_name": pkg_name,
                            "description": description or title,
                            "severity": severity,
                            "vendor_priority": vendor_priority,
                            "cvss_score": cvss_score,
                            "cvss_vector": cvss_vector,
                            "cvss_version": cvss_version,
                            "status": status_raw,
                            "fixed_version": fixed_ver,
                            "usns": list(usn_ids),
                            "status_note": status_note,
                            "published_at": public_date,
                            "vendor_url": vendor_url,
                        }
                    )
                continue
            obj_ref, state_ref, test_comment = test_info
            pkg_names = objects_map.get(obj_ref or "", [])
            if not pkg_names:
                continue
            if normalized_targets is not None and not any(_strip_arch(p) in normalized_targets for p in pkg_names):
                continue

            fixed_ver = states_map.get(state_ref or "") if state_ref else None
            # Ubuntu OVAL often encodes epoch prefix like 0:1.2.3-4; keep as-is for dpkg compare
            comment = crit_comment or test_comment
            status_raw, status_note = _classify_ubuntu_comment(comment)
            if fixed_ver and status_raw == "unknown":
                status_raw = "fixed"
            if vendor_priority == "negligible" and status_raw == "needs-triage":
                status_raw = "ignored"

            for pkg_name in pkg_names:
                base_pkg_name = _strip_arch(pkg_name)
                if normalized_targets is not None and base_pkg_name not in normalized_targets:
                    continue
                matches.setdefault(base_pkg_name, []).append(
                    {
                        "vuln_id": cve_id,
                        "package_name": pkg_name,
                        "description": description or title,
                        "severity": severity,
                        "vendor_priority": vendor_priority,
                        "cvss_score": cvss_score,
                        "cvss_vector": cvss_vector,
                        "cvss_version": cvss_version,
                        "status": status_raw,  # 'fixed', 'needed', 'pending', 'deferred', 'ignored', 'needs-triage'
                        "fixed_version": fixed_ver,
                        "usns": list(usn_ids),
                        "status_note": status_note,
                        "published_at": public_date,
                        "vendor_url": vendor_url,
                    }
                )

    return matches, total_defs


_ESM_VERSION_RE = re.compile(r"[+~]esm\d*", re.IGNORECASE)


def _is_esm_version(version: Optional[str]) -> bool:
    return bool(version and _ESM_VERSION_RE.search(version))


def parse_ubuntu_usn_oval_xml(
    xml_bytes: bytes,
    target_packages: Optional[set[str]] = None,
) -> tuple[dict[tuple[str, str], dict[str, Any]], int]:
    """Parse Canonical USN OVAL XML (class='patch') into {(base_pkg, cve_id): fix_info}."""
    from patchmon.engine.version_cmp import compare_deb_versions

    root = ET.fromstring(xml_bytes)
    normalized_targets: Optional[set[str]] = (
        {_strip_arch(p) for p in target_packages if p} if target_packages is not None else None
    )

    variables_map = {
        elem.attrib["id"]: [value.text.strip() for value in elem if _local_tag(value.tag) == "value" and value.text]
        for elem in root.iter()
        if _local_tag(elem.tag) == "constant_variable" and elem.attrib.get("id")
    }
    objects_map: dict[str, list[str]] = {}
    states_map: dict[str, Optional[str]] = {}
    tests_map: dict[str, tuple[Optional[str], Optional[str]]] = {}

    for elem in root.iter():
        tag = _local_tag(elem.tag)
        if tag == "dpkginfo_object":
            oid = elem.attrib.get("id", "")
            names: list[str] = []
            for child in elem:
                if _local_tag(child.tag) == "name":
                    var_ref = child.attrib.get("var_ref")
                    if var_ref:
                        names.extend(variables_map.get(var_ref, []))
                    elif child.text and child.text.strip():
                        names.append(child.text.strip())
            if oid and names:
                objects_map[oid] = names
        elif tag == "dpkginfo_state":
            sid = elem.attrib.get("id", "")
            evr_val: Optional[str] = None
            for child in elem:
                if _local_tag(child.tag) == "evr" and child.text:
                    evr_val = child.text.strip()
            if sid:
                states_map[sid] = evr_val
        elif tag == "dpkginfo_test":
            tid = elem.attrib.get("id", "")
            obj_ref: Optional[str] = None
            state_ref: Optional[str] = None
            for child in elem:
                ctag = _local_tag(child.tag)
                if ctag == "object":
                    obj_ref = child.attrib.get("object_ref")
                elif ctag == "state":
                    state_ref = child.attrib.get("state_ref")
            if tid:
                tests_map[tid] = (obj_ref, state_ref)

    fixes: dict[tuple[str, str], dict[str, Any]] = {}
    total_defs = 0

    for def_elem in root.iter():
        if _local_tag(def_elem.tag) != "definition":
            continue
        if def_elem.attrib.get("class") != "patch":
            continue
        total_defs += 1

        usn_id = ""
        usn_url = ""
        title = ""
        description = ""
        issued_at: Optional[str] = None
        cve_meta: dict[str, dict[str, Any]] = {}
        criteria_elem = None

        for child in def_elem:
            ctag = _local_tag(child.tag)
            if ctag == "metadata":
                for mchild in child:
                    mtag = _local_tag(mchild.tag)
                    if mtag == "title" and mchild.text:
                        title = mchild.text.strip()
                    elif mtag == "description" and mchild.text:
                        description = mchild.text.strip()
                    elif mtag == "reference":
                        src = (mchild.attrib.get("source") or "").upper()
                        if src == "USN" and not usn_id:
                            usn_id = (mchild.attrib.get("ref_id") or "").strip()
                            usn_url = (mchild.attrib.get("ref_url") or "").strip()
                        elif src == "CVE":
                            cm = re.search(r"CVE-\d{4}-\d{4,}", mchild.attrib.get("ref_id") or "", re.IGNORECASE)
                            if cm:
                                cve_meta.setdefault(cm.group(0).upper(), {})
                    elif mtag == "advisory":
                        for achild in mchild:
                            atag = _local_tag(achild.tag)
                            if atag == "issued" and achild.attrib.get("date"):
                                issued_at = achild.attrib["date"].strip()
                            elif atag == "cve":
                                cm = re.search(r"CVE-\d{4}-\d{4,}", achild.text or "", re.IGNORECASE)
                                if not cm:
                                    continue
                                cid = cm.group(0).upper()
                                prio = (achild.attrib.get("priority") or "").strip().lower() or None
                                score: Optional[float] = None
                                if achild.attrib.get("cvss_score") is not None:
                                    try:
                                        score = float(achild.attrib["cvss_score"])
                                    except ValueError:
                                        score = None
                                vec = (achild.attrib.get("cvss_vector") or "").strip() or None
                                cve_meta[cid] = {
                                    "vendor_priority": prio,
                                    "severity": _map_ubuntu_severity(prio or ""),
                                    "cvss_score": score,
                                    "cvss_vector": vec,
                                    "cvss_version": _infer_cvss_version(vec),
                                    "href": (achild.attrib.get("href") or "").strip() or f"https://ubuntu.com/security/{cid}",
                                }
            elif ctag == "criteria":
                criteria_elem = child

        if not cve_meta or criteria_elem is None:
            continue

        for crit in criteria_elem.iter():
            if _local_tag(crit.tag) != "criterion":
                continue
            tref = crit.attrib.get("test_ref", "")
            test_info = tests_map.get(tref)
            if not test_info:
                continue
            obj_ref, state_ref = test_info
            fixed_ver = states_map.get(state_ref or "") if state_ref else None
            if not fixed_ver:
                continue
            pkg_names = objects_map.get(obj_ref or "", [])
            if not pkg_names:
                continue
            is_esm = _is_esm_version(fixed_ver)
            for raw_pkg in pkg_names:
                base_pkg = _strip_arch(raw_pkg)
                if normalized_targets is not None and base_pkg not in normalized_targets:
                    continue
                for cid, meta in cve_meta.items():
                    key = (base_pkg, cid)
                    candidate = {
                        "vuln_id": cid,
                        "package_name": base_pkg,
                        "description": description or title,
                        "severity": meta.get("severity") or "UNKNOWN",
                        "vendor_priority": meta.get("vendor_priority"),
                        "cvss_score": meta.get("cvss_score"),
                        "cvss_vector": meta.get("cvss_vector"),
                        "cvss_version": meta.get("cvss_version"),
                        "status": "fixed",
                        "fixed_version": fixed_ver,
                        "is_esm": is_esm,
                        "vendor_advisory_id": usn_id or None,
                        "status_note": f"Ubuntu Pro (ESM) diperlukan untuk memasang {fixed_ver}." if is_esm else None,
                        "published_at": issued_at,
                        "vendor_url": usn_url or meta.get("href") or f"https://ubuntu.com/security/{cid}",
                    }
                    prev = fixes.get(key)
                    if prev is None:
                        fixes[key] = candidate
                    elif prev["is_esm"] and not candidate["is_esm"]:
                        # Prefer standard apt fix over ESM-only fix
                        fixes[key] = candidate
                    elif prev["is_esm"] == candidate["is_esm"]:
                        try:
                            if compare_deb_versions(candidate["fixed_version"], prev["fixed_version"]) < 0:
                                fixes[key] = candidate
                        except Exception:
                            pass

    return fixes, total_defs


def merge_usn_fixes_into_oval(
    oval_matches: dict[str, list[dict[str, Any]]],
    usn_fixes: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Overlay USN-released fixed versions onto CVE OVAL matches missing fixed_version."""
    if not usn_fixes:
        return oval_matches
    merged: dict[str, list[dict[str, Any]]] = {k: [dict(x) for x in v] for k, v in oval_matches.items()}
    covered: set[tuple[str, str]] = set()

    for pkg_name, entries in merged.items():
        base_pkg = _strip_arch(pkg_name)
        for entry in entries:
            cid = str(entry.get("vuln_id") or "").upper()
            fix = usn_fixes.get((base_pkg, cid))
            if not fix:
                continue
            covered.add((base_pkg, cid))
            cur_fixed = entry.get("fixed_version")
            cur_is_esm = _is_esm_version(cur_fixed)
            if not cur_fixed or (cur_is_esm and not fix["is_esm"]):
                entry["status"] = "fixed"
                entry["fixed_version"] = fix["fixed_version"]
                entry["is_esm"] = fix["is_esm"]
                entry["vendor_advisory_id"] = fix.get("vendor_advisory_id") or entry.get("vendor_advisory_id")
                entry["status_note"] = fix.get("status_note")
                if fix.get("vendor_url"):
                    entry["vendor_url"] = fix["vendor_url"]
                for k in ("cvss_score", "cvss_vector", "cvss_version", "vendor_priority"):
                    if entry.get(k) is None and fix.get(k) is not None:
                        entry[k] = fix[k]
            elif entry.get("fixed_version") and _is_esm_version(entry.get("fixed_version")):
                entry["is_esm"] = True

    for (base_pkg, cid), fix in usn_fixes.items():
        if (base_pkg, cid) not in covered:
            merged.setdefault(base_pkg, []).append(dict(fix))
    return merged


def extract_usn_notice_fixes(
    notice_json: dict[str, Any],
    codename: str,
    target_packages: Optional[set[str]] = None,
) -> dict[tuple[str, str], dict[str, Any]]:
    """Extract {(base_pkg, cve_id): fix_info} from Canonical /security/notices/USN-XXXX-Y.json."""
    from patchmon.engine.version_cmp import compare_deb_versions

    usn_id = str(notice_json.get("id") or "").strip().upper()
    if not usn_id:
        return {}
    cves = [
        str(c).strip().upper()
        for c in (notice_json.get("cves_ids") or [])
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(c).strip(), re.IGNORECASE)
    ]
    rel_pkgs = (notice_json.get("release_packages") or {}).get(codename.lower()) or []
    if not cves or not rel_pkgs:
        return {}

    normalized_targets: Optional[set[str]] = (
        {_strip_arch(p) for p in target_packages if p} if target_packages is not None else None
    )
    usn_url = f"https://ubuntu.com/security/notices/{usn_id}"
    desc = str(notice_json.get("summary") or notice_json.get("description") or "").strip()
    issued_at = str(notice_json.get("published") or "").strip() or None
    fixes: dict[tuple[str, str], dict[str, Any]] = {}

    for pkg_entry in rel_pkgs:
        if not isinstance(pkg_entry, dict) or pkg_entry.get("is_source"):
            continue
        base_pkg = _strip_arch(str(pkg_entry.get("name") or ""))
        ver = str(pkg_entry.get("version") or "").strip()
        if not base_pkg or not ver:
            continue
        if normalized_targets is not None and base_pkg not in normalized_targets:
            continue
        pocket = str(pkg_entry.get("pocket") or "").lower()
        is_esm = _is_esm_version(ver) or "esm" in pocket
        for cid in cves:
            key = (base_pkg, cid)
            candidate = {
                "vuln_id": cid,
                "package_name": base_pkg,
                "description": desc,
                "severity": "UNKNOWN",
                "status": "fixed",
                "fixed_version": ver,
                "is_esm": is_esm,
                "vendor_advisory_id": usn_id,
                "status_note": f"Ubuntu Pro (ESM) diperlukan untuk memasang {ver}." if is_esm else None,
                "published_at": issued_at,
                "vendor_url": usn_url,
            }
            prev = fixes.get(key)
            if prev is None or (prev["is_esm"] and not candidate["is_esm"]):
                fixes[key] = candidate
            elif prev["is_esm"] == candidate["is_esm"]:
                try:
                    if compare_deb_versions(candidate["fixed_version"], prev["fixed_version"]) < 0:
                        fixes[key] = candidate
                except Exception:
                    pass
    return fixes


def _kernel_source_from_running(running_kernel: Optional[str]) -> str:
    if not running_kernel:
        return "linux"
    parts = running_kernel.lower().split("-")
    suffix = "-".join(parts[1:])
    if suffix and suffix.split("-", 1)[0].isdigit():
        suffix = suffix.split("-", 1)[1] if "-" in suffix else ""
    if not suffix or suffix in {"generic", "lowlatency"}:
        return "linux"
    return f"linux-{suffix}"


def extract_kernel_api_status(
    cve_json: dict[str, Any],
    codename: str,
    kernel_source_pkg: str,
) -> Optional[tuple[str, Optional[str], Optional[str]]]:
    """Return (status, target_ver, note) for kernel_source_pkg in Canonical CVE JSON."""
    codename_l = codename.lower()
    src_l = kernel_source_pkg.lower()
    mitigation = re.sub(r"\s+", " ", str(cve_json.get("mitigation") or "")).strip()
    for pkg in cve_json.get("packages") or []:
        if str(pkg.get("name") or "").lower() != src_l:
            continue
        for st in pkg.get("statuses") or []:
            if str(st.get("release_codename") or "").lower() != codename_l:
                continue
            status = str(st.get("status") or "").lower()
            desc = str(st.get("description") or "").strip() or None
            if status == "pending":
                return "pending", desc, (
                    f"Canonical sedang menyiapkan perbaikan kernel ({desc}). Belum rilis di apt."
                    if desc else "Canonical sedang menyiapkan perbaikan kernel (status: pending)."
                )
            if status == "needed":
                if mitigation:
                    return "needed", None, f"Mitigasi resmi Canonical: {mitigation}"
                return "needed", None, "Kernel aktif terdampak; belum ada patch resmi dari Canonical (needed)."
            if status == "released" and desc:
                return "fixed", desc, None
            if status in {"ignored", "deferred", "not-affected", "dne"}:
                return "ignored", None, f"Canonical status kernel: {status}."
    return None


class UbuntuTrackerFeed:
    """Syncs and parses Canonical Ubuntu CVE OVAL + USN OVAL XML + optional Ubuntu Security API JSON."""

    def __init__(self, fetcher: CachedFeedFetcher, oval_base_url: str, api_base_url: str) -> None:
        self.fetcher = fetcher
        self.oval_base_url = oval_base_url.rstrip("/")
        self.api_base_url = api_base_url.rstrip("/")

    def build_oval_url(self, codename: str) -> str:
        return f"{self.oval_base_url}/com.ubuntu.{codename}.cve.oval.xml.bz2"

    def build_usn_oval_url(self, codename: str) -> str:
        return f"{self.oval_base_url}/com.ubuntu.{codename}.usn.oval.xml.bz2"

    async def sync(self, codename: str, force: bool = False) -> tuple[Optional[Path], FeedSyncResult]:
        url = self.build_oval_url(codename)
        return await self.fetcher.fetch_to_file(
            feed_name="ubuntu_oval",
            url=url,
            cache_filename=f"ubuntu_{codename}_cve.oval.xml.bz2",
            force=force,
        )

    async def sync_usn(self, codename: str, force: bool = False) -> tuple[Optional[Path], FeedSyncResult]:
        url = self.build_usn_oval_url(codename)
        return await self.fetcher.fetch_to_file(
            feed_name="ubuntu_usn_oval",
            url=url,
            cache_filename=f"ubuntu_{codename}_usn.oval.xml.bz2",
            force=force,
        )

    def lookup_packages(
        self,
        cache_path: Path,
        target_packages: set[str],
        running_kernel: Optional[str] = None,
        running_arch: Optional[str] = None,
    ) -> tuple[dict[str, list[dict[str, Any]]], int]:
        compressed = cache_path.read_bytes()
        xml_bytes = bz2.decompress(compressed) if cache_path.suffix == ".bz2" else compressed
        return parse_ubuntu_cve_oval_xml(
            xml_bytes,
            target_packages=target_packages,
            running_kernel=running_kernel,
            running_arch=running_arch,
        )

    def lookup_usn_fixes(
        self,
        cache_path: Path,
        target_packages: set[str],
    ) -> tuple[dict[tuple[str, str], dict[str, Any]], int]:
        compressed = cache_path.read_bytes()
        xml_bytes = bz2.decompress(compressed) if cache_path.suffix == ".bz2" else compressed
        return parse_ubuntu_usn_oval_xml(xml_bytes, target_packages=target_packages)

    async def fetch_usn_notice_detail(self, usn_id: str) -> Optional[dict[str, Any]]:
        """Fetch a single Canonical USN notice JSON (cached 24h) as fallback when CDN OVAL lags."""
        clean_id = usn_id.strip().upper()
        if not re.fullmatch(r"USN-\d{3,}-\d+", clean_id):
            return None
        cache_file, res = await self.fetcher.fetch_to_file(
            feed_name=f"ubuntu_usn_api_{clean_id}",
            url=f"{self.api_base_url}/notices/{clean_id}.json",
            cache_filename=f"ubuntu_usns/{clean_id}.json",
            max_age_seconds=24 * 3600,
        )
        if not cache_file or res.last_status == "error":
            return None
        try:
            import json
            return json.loads(cache_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return None

    async def enrich_missing_usn_fixes(
        self,
        oval_matches: dict[str, list[dict[str, Any]]],
        codename: str,
        target_packages: set[str],
        max_notices: int = 25,
    ) -> dict[str, list[dict[str, Any]]]:
        """Fallback to /security/notices/<USN>.json for CVEs referencing a USN yet lacking fixed_version."""
        import asyncio

        needed_usns: list[str] = []
        seen: set[str] = set()
        for entries in oval_matches.values():
            for e in entries:
                if e.get("fixed_version"):
                    continue
                for uid in e.get("usns") or []:
                    if uid not in seen:
                        seen.add(uid)
                        needed_usns.append(uid)
                        if len(needed_usns) >= max_notices:
                            break
                if len(needed_usns) >= max_notices:
                    break
            if len(needed_usns) >= max_notices:
                break

        if not needed_usns:
            return oval_matches

        sem = asyncio.Semaphore(5)

        async def _get(uid: str) -> dict[tuple[str, str], dict[str, Any]]:
            async with sem:
                doc = await self.fetch_usn_notice_detail(uid)
                if not doc:
                    return {}
                return extract_usn_notice_fixes(doc, codename, target_packages=target_packages)

        results = await asyncio.gather(*(_get(uid) for uid in needed_usns))
        combined: dict[tuple[str, str], dict[str, Any]] = {}
        for part in results:
            combined.update(part)
        return merge_usn_fixes_into_oval(oval_matches, combined) if combined else oval_matches

    async def enrich_kernel_pending_statuses(
        self,
        oval_matches: dict[str, list[dict[str, Any]]],
        codename: str,
        running_kernel: Optional[str],
        max_lookups: int = 100,
        loaded_modules: Optional[list[str]] = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Distinguish 'pending' vs true 'needed' (+ mitigation notes) for active unpatched kernel CVEs."""
        import asyncio

        if not running_kernel:
            return oval_matches
        kernel_src = _kernel_source_from_running(running_kernel)
        mods_set = {m.strip().lower().replace("-", "_") for m in (loaded_modules or []) if m.strip()}
        is_active_fn = None
        if mods_set:
            from patchmon.engine.matcher import is_active_kernel_cve as _is_active
            is_active_fn = _is_active

        by_cve: dict[str, tuple[int, int, int, float, list[dict[str, Any]]]] = {}
        for pname, entries in oval_matches.items():
            if not pname.startswith("linux-image-"):
                continue
            for e in entries:
                if e.get("status") != "needed" or e.get("fixed_version"):
                    continue
                sev = str(e.get("severity") or "").upper()
                if sev not in {"CRITICAL", "HIGH"}:
                    continue
                if is_active_fn is not None and not is_active_fn(e.get("description") or "", mods_set):
                    continue
                cid = str(e.get("vuln_id") or "")
                m_cid = re.match(r"^CVE-(\d{4})-(\d+)$", cid, re.IGNORECASE)
                if not m_cid:
                    continue
                prio_rank = 0 if sev == "CRITICAL" else 1
                year, seq = int(m_cid.group(1)), int(m_cid.group(2))
                cvss = float(e.get("cvss_score") or 0.0)
                if cid not in by_cve:
                    by_cve[cid] = (prio_rank, -year, -seq, -cvss, [e])
                else:
                    by_cve[cid][4].append(e)
        if not by_cve:
            return oval_matches

        ordered_cids = sorted(by_cve.keys(), key=lambda c: by_cve[c][:4])[:max_lookups]

        sem = asyncio.Semaphore(8)

        async def _get(cid: str) -> tuple[str, Optional[tuple[str, Optional[str], Optional[str]]]]:
            async with sem:
                doc = await self.fetch_cve_detail(cid)
                if not doc:
                    return cid, None
                return cid, extract_kernel_api_status(doc, codename, kernel_src)

        api_map = dict(await asyncio.gather(*(_get(cid) for cid in ordered_cids)))
        for cid in ordered_cids:
            res = api_map.get(cid)
            if not res:
                continue
            st, target_ver, note = res
            for entry in by_cve[cid][4]:
                entry["status"] = st
                if target_ver and st in {"pending", "fixed"}:
                    entry["fixed_version"] = target_ver
                if note:
                    entry["status_note"] = note
        return oval_matches

    async def fetch_cve_detail(self, cve_id: str) -> Optional[dict[str, Any]]:
        """Optionally enrich a matched CVE via Ubuntu Security JSON API."""
        cache_file, res = await self.fetcher.fetch_to_file(
            feed_name=f"ubuntu_api_{cve_id}",
            url=f"{self.api_base_url}/cves/{cve_id}.json",
            cache_filename=f"ubuntu_cves/{cve_id}.json",
            max_age_seconds=24 * 3600,
        )
        if not cache_file or res.last_status == "error":
            return None
        try:
            import json
            return json.loads(cache_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return None
