#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Build clean Mainland China IPv4/IPv6 CIDR lists using pure Python stdlib.

Sources (Scheme 2 - high coverage without ispip.clang.cn pollution):
- IPv4: gaoyifan/china-operator-ip (china.txt) U chnroutes2 (optional fallback) - EXCLUDE_IPS
- IPv6: gaoyifan/china-operator-ip (china6.txt) - EXCLUDE_IPS

Outputs:
- all_cn.txt (IPv4 CIDRs)
- all_cn_ipv6.txt (IPv6 CIDRs)
- Optional --out-combined <path> (combined IPv4 + IPv6 CIDRs for mrs/mmdb build)
"""
from __future__ import annotations

import argparse
import ipaddress
import pathlib
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent

GAOYIFAN_V4_URLS = [
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
    "https://gaoyifan.github.io/china-operator-ip/china.txt",
]

CHNROUTES2_V4_URLS = [
    "https://chnroutes2.cdn.skk.moe/chnroutes.txt",
    "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt",
]

GAOYIFAN_V6_URLS = [
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt",
    "https://gaoyifan.github.io/china-operator-ip/china6.txt",
]

# Manual exclusions (supports single IP or IPv4/IPv6 CIDR)
EXCLUDE_IPS: list[str] = [
    "94.118.188.0/23",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; Energetic3906-rule-builder/1.0)",
}


def fetch_first(urls: list[str], label: str, timeout: int = 30) -> tuple[str, str]:
    errors: list[str] = []
    for url in urls:
        req = urllib.request.Request(url, headers=HEADERS)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    errors.append(f"{url} -> HTTP {resp.status}")
                    continue
                body = resp.read().decode("utf-8", errors="replace")
                head = body[:1024].lower()
                if "<html" in head or "<!doctype" in head:
                    errors.append(f"{url} -> received HTML instead of CIDR list")
                    continue
                print(f"[OK] {label}: {url} ({len(body)} bytes)")
                return url, body
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            errors.append(f"{url} -> {exc}")
    raise RuntimeError(f"All mirrors failed for {label}:\n  " + "\n  ".join(errors))


def parse_cidrs(text: str, version: int) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.upper().startswith("IP-CIDR"):
            parts = line.split(",")
            if len(parts) < 2:
                continue
            line = parts[1].strip()
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if net.version == version:
            nets.append(net)
    return nets


def exclude_networks(nets: list, excludes: list) -> list:
    result = list(nets)
    for ex in excludes:
        next_result = []
        for net in result:
            if net.version != ex.version or not net.overlaps(ex):
                next_result.append(net)
            elif ex.supernet_of(net):
                continue
            else:
                next_result.extend(net.address_exclude(ex))
        result = next_result
    return list(ipaddress.collapse_addresses(result))


def check_drop_guard(new_count: int, existing_path: pathlib.Path, min_count: int, label: str) -> None:
    if new_count < min_count:
        raise RuntimeError(f"[GUARD] {label} count {new_count} below minimum {min_count}")
    if existing_path.exists():
        old_lines = [
            l.strip() for l in existing_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if l.strip() and not l.strip().startswith("#")
        ]
        # Only apply 70% drop guard if previous file wasn't way larger due to different upstream
        if old_lines and new_count < int(len(old_lines) * 0.7):
            raise RuntimeError(
                f"[GUARD] {label} count dropped too sharply: {len(old_lines)} -> {new_count} (<70%)"
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build CN IPv4/IPv6 CIDR lists")
    parser.add_argument("--out-combined", type=pathlib.Path, default=None, help="Optional combined output path")
    parser.add_argument("--no-drop-guard", action="store_true", help="Disable relative drop guard")
    args = parser.parse_args()

    # Fetch required sources
    _, g_v4_text = fetch_first(GAOYIFAN_V4_URLS, "gaoyifan IPv4")
    _, g_v6_text = fetch_first(GAOYIFAN_V6_URLS, "gaoyifan IPv6")

    g_v4 = parse_cidrs(g_v4_text, 4)
    g_v6 = parse_cidrs(g_v6_text, 6)
    if len(g_v4) < 2000:
        raise RuntimeError(f"gaoyifan IPv4 count unexpectedly low: {len(g_v4)}")
    if len(g_v6) < 800:
        raise RuntimeError(f"gaoyifan IPv6 count unexpectedly low: {len(g_v6)}")

    # Fetch optional chnroutes2 IPv4 supplement
    c_v4: list[ipaddress.IPv4Network] = []
    try:
        _, c_v4_text = fetch_first(CHNROUTES2_V4_URLS, "chnroutes2 IPv4")
        c_v4 = parse_cidrs(c_v4_text, 4)
        if len(c_v4) < 2000:
            print(f"[WARN] chnroutes2 IPv4 count unexpectedly low ({len(c_v4)}), falling back to pure gaoyifan")
            c_v4 = []
    except RuntimeError as exc:
        print(f"[WARN] {exc}\n[WARN] Falling back to pure gaoyifan IPv4.")
        c_v4 = []

    merged_v4 = list(ipaddress.collapse_addresses(g_v4 + c_v4))
    merged_v6 = list(ipaddress.collapse_addresses(g_v6))

    ex_v4 = [ipaddress.ip_network(x, strict=False) for x in EXCLUDE_IPS if ipaddress.ip_network(x, strict=False).version == 4]
    ex_v6 = [ipaddress.ip_network(x, strict=False) for x in EXCLUDE_IPS if ipaddress.ip_network(x, strict=False).version == 6]

    final_v4 = exclude_networks(merged_v4, ex_v4)
    final_v6 = exclude_networks(merged_v6, ex_v6)

    out_v4 = ROOT / "all_cn.txt"
    out_v6 = ROOT / "all_cn_ipv6.txt"

    if not args.no_drop_guard:
        check_drop_guard(len(final_v4), out_v4, 2500, "all_cn.txt")
        check_drop_guard(len(final_v6), out_v6, 800, "all_cn_ipv6.txt")
    elif len(final_v4) < 2500 or len(final_v6) < 800:
        raise RuntimeError(f"Final CIDR counts too low: v4={len(final_v4)}, v6={len(final_v6)}")

    v4_lines = [str(n) for n in sorted(final_v4, key=lambda n: (int(n.network_address), n.prefixlen))]
    v6_lines = [str(n) for n in sorted(final_v6, key=lambda n: (int(n.network_address), n.prefixlen))]

    out_v4.write_text("\n".join(v4_lines) + "\n", encoding="utf-8", newline="\n")
    out_v6.write_text("\n".join(v6_lines) + "\n", encoding="utf-8", newline="\n")

    print(
        f"[DONE] IPv4: gaoyifan={len(g_v4)}, chnroutes2={len(c_v4)}, final={len(v4_lines)} -> {out_v4}"
    )
    print(f"[DONE] IPv6: gaoyifan={len(g_v6)}, final={len(v6_lines)} -> {out_v6}")

    if args.out_combined:
        combined = sorted(set(v4_lines) | set(v6_lines))
        args.out_combined.parent.mkdir(parents=True, exist_ok=True)
        args.out_combined.write_text("\n".join(combined) + "\n", encoding="utf-8", newline="\n")
        print(f"[DONE] Combined: {len(combined)} CIDRs -> {args.out_combined}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
