"""Ecosystem-accurate version comparison (Debian dpkg, RPM, PEP 440, SemVer)."""

from __future__ import annotations

import re
from itertools import zip_longest
from typing import Tuple

from packaging.version import InvalidVersion, Version


def _split_deb(ver: str) -> Tuple[int, str, str]:
    v = ver.strip()
    epoch = 0
    if ":" in v:
        ep_str, v = v.split(":", 1)
        if ep_str.isdigit():
            epoch = int(ep_str)
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, "0"
    return epoch, upstream, revision


def _deb_char_order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _cmp_deb_fragment(a: str, b: str) -> int:
    i, j = 0, 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        # Compare non-digit prefixes
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ca = _deb_char_order(a[i]) if i < la else 0
            cb = _deb_char_order(b[j]) if j < lb else 0
            if ca != cb:
                return -1 if ca < cb else 1
            if i < la and not a[i].isdigit():
                i += 1
            if j < lb and not b[j].isdigit():
                j += 1

        # Compare numeric parts
        ni = i
        while i < la and a[i].isdigit():
            i += 1
        nj = j
        while j < lb and b[j].isdigit():
            j += 1
        va = int(a[ni:i]) if i > ni else 0
        vb = int(b[nj:j]) if j > nj else 0
        if va != vb:
            return -1 if va < vb else 1
    return 0


def compare_deb_versions(a: str, b: str) -> int:
    """Compare two Debian/Ubuntu package versions according to dpkg rules."""
    ea, ua, ra = _split_deb(a)
    eb, ub, rb = _split_deb(b)
    if ea != eb:
        return -1 if ea < eb else 1
    u_cmp = _cmp_deb_fragment(ua, ub)
    if u_cmp != 0:
        return u_cmp
    return _cmp_deb_fragment(ra, rb)


def _split_rpm(ver: str) -> Tuple[int, str, str]:
    v = ver.strip()
    epoch = 0
    if ":" in v:
        ep_str, v = v.split(":", 1)
        if ep_str.isdigit():
            epoch = int(ep_str)
    if "-" in v:
        version, release = v.rsplit("-", 1)
    else:
        version, release = v, ""
    return epoch, version, release


def _rpm_segment_cmp(a: str, b: str) -> int:
    tokens_a = re.findall(r"[A-Za-z]+|\d+|~|\^", a)
    tokens_b = re.findall(r"[A-Za-z]+|\d+|~|\^", b)
    for ta, tb in zip_longest(tokens_a, tokens_b, fillvalue=""):
        if ta == tb:
            continue
        if ta == "~":
            return -1
        if tb == "~":
            return 1
        if ta == "^":
            return -1 if tb else 1
        if tb == "^":
            return 1 if ta else -1
        if not ta:
            return -1
        if not tb:
            return 1
        if ta.isdigit() and tb.isdigit():
            ia, ib = int(ta), int(tb)
            if ia != ib:
                return -1 if ia < ib else 1
        elif ta.isdigit():
            return 1
        elif tb.isdigit():
            return -1
        else:
            return -1 if ta < tb else 1
    return 0


def compare_rpm_versions(a: str, b: str) -> int:
    ea, va, ra = _split_rpm(a)
    eb, vb, rb = _split_rpm(b)
    if ea != eb:
        return -1 if ea < eb else 1
    vc = _rpm_segment_cmp(va, vb)
    if vc != 0:
        return vc
    return _rpm_segment_cmp(ra, rb)


def compare_alpine_versions(a: str, b: str) -> int:
    """Compare Alpine apk versions such as 1.37.0-r19 vs 1.37.0-r20."""
    def _parse(v: str) -> Tuple[Tuple[int, ...], int]:
        cleaned = v.strip().lstrip("v")
        main, _, rev = cleaned.rpartition("-r")
        if not main:
            main = cleaned
        nums = tuple(int(p) for p in re.findall(r"\d+", main))
        rev_num = int(rev) if rev.isdigit() else 0
        return nums, rev_num

    na, ra = _parse(a)
    nb, rb = _parse(b)
    if na != nb:
        return -1 if na < nb else 1
    if ra != rb:
        return -1 if ra < rb else 1
    return 0


def compare_semver(a: str, b: str) -> int:
    def _parse(v: str) -> Tuple[Tuple[int, ...], str]:
        cleaned = v.strip().lstrip("v")
        main, _, pre = cleaned.partition("-")
        nums = tuple(int(p) if p.isdigit() else 0 for p in main.split("."))
        while len(nums) < 3:
            nums = (*nums, 0)
        return nums, pre

    na, pa = _parse(a)
    nb, pb = _parse(b)
    if na != nb:
        return -1 if na < nb else 1
    if not pa and not pb:
        return 0
    if not pa:
        return 1
    if not pb:
        return -1
    return -1 if pa < pb else (1 if pa > pb else 0)


def compare_pypi_versions(a: str, b: str) -> int:
    try:
        va = Version(a.strip())
        vb = Version(b.strip())
        if va < vb:
            return -1
        if va > vb:
            return 1
        return 0
    except InvalidVersion:
        return compare_semver(a, b)


def compare_versions(a: str, b: str, ecosystem: str) -> int:
    """Compare version `a` vs `b` for a given package ecosystem (-1, 0, +1)."""
    eco = ecosystem.split(":", 1)[0].lower()
    if eco in {"debian", "ubuntu"}:
        return compare_deb_versions(a, b)
    if eco in {"rocky linux", "almalinux", "red hat", "rhel", "centos"}:
        return compare_rpm_versions(a, b)
    if eco == "alpine":
        return compare_alpine_versions(a, b)
    if eco == "pypi":
        return compare_pypi_versions(a, b)
    return compare_semver(a, b)


def is_version_less_than(installed: str, fixed: str, ecosystem: str) -> bool:
    return compare_versions(installed, fixed, ecosystem) < 0
