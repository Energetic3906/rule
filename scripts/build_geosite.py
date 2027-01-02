#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Build geosite.list (CN domains for DNS routing only).

Data sources:
- felixonmars/dnsmasq-china-list (accelerated-domains.china.conf)
- Cisco Umbrella Top 1M (top-1m.csv.zip)

Fixes the previous leading-dot substring bug so bare root domains
like `bigolive.tv`, `imolive.tv`, `tiktokrow-cdn.com` are properly excluded.
"""
from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import pathlib
import sys
import urllib.error
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

DNSMASQ_CHINA_URLS = [
    "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/refs/heads/master/accelerated-domains.china.conf",
    "https://cdn.jsdelivr.net/gh/felixonmars/dnsmasq-china-list@master/accelerated-domains.china.conf",
]

UMBRELLA_TOP1M_URLS = [
    "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
    "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
]

# Exact suffix boundary exclusions: matches `domain == s` or `domain.endswith("." + s)`
EXCLUDE_SUFFIXES: list[str] = [
    "microsoft.com",
    "adobe.com",
    "top",
    "wang",
    "bigolive.tv",
    "imolive.tv",
    "windowsupdate.com",
    "tiktokrow-cdn.com",
    "live.com",
]

# Keyword substring exclusions
EXCLUDE_KEYWORDS: list[str] = [
    "pikpak",
    "deepseek",
]

# Manual domains bypassing Top 1M filter
MANUAL_DOMAINS: list[str] = [
    "cn",
    "djigate.com",
    "djiits.com",
    "xn--fiqs8s",   # .中国（简体）
    "xn--fiqz9s",   # .中國（繁体）
    "xn--55qx5d",   # .公司
    "xn--io0a7i",   # .网络
    "xn--zfr164b",  # .政务
    "xn--55qw42g",  # .公益
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; Energetic3906-rule-builder/1.0)",
}

# Fallback multi-level ccTLDs if tldextract is not installed locally
_TWO_LEVEL_SUFFIXES = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "bj.cn", "sh.cn", "tj.cn", "cq.cn", "he.cn", "sx.cn", "nm.cn", "ln.cn",
    "jl.cn", "hl.cn", "js.cn", "zj.cn", "ah.cn", "fj.cn", "jx.cn", "sd.cn",
    "ha.cn", "hb.cn", "hn.cn", "gd.cn", "gx.cn", "hi.cn", "sc.cn", "gz.cn",
    "yn.cn", "xz.cn", "sn.cn", "gs.cn", "qh.cn", "nx.cn", "xj.cn", "tw.cn",
    "hk.cn", "mo.cn",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ad.jp",
    "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk", "idv.hk",
    "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw", "idv.tw",
    "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.br", "net.br", "org.br", "co.kr", "or.kr", "ne.kr",
    "co.in", "net.in", "org.in", "com.my", "com.vn", "co.id", "co.th",
    "com.ph", "com.mx", "com.tr", "com.ar", "com.sa", "com.eg", "co.nz",
    "co.za", "co.il", "eu.org", "github.io", "gitlab.io", "pages.dev",
}


def is_excluded(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    for kw in EXCLUDE_KEYWORDS:
        if kw in d:
            return True
    for suf in EXCLUDE_SUFFIXES:
        s = suf.lstrip(".").lower()
        if d == s or d.endswith("." + s):
            return True
    return False


def make_root_extractor():
    try:
        import tldextract  # type: ignore

        ext = tldextract.TLDExtract(suffix_list_urls=())
        print("[INFO] Using tldextract for eTLD+1 extraction")
        return lambda d: ext(d).registered_domain.lower()
    except ImportError:
        print("[WARN] tldextract not installed, using built-in ccTLD fallback extractor")

        def fallback(d: str) -> str:
            parts = d.strip().lower().rstrip(".").split(".")
            if len(parts) < 2:
                return ""
            if len(parts) == 2:
                return d
            tail2 = ".".join(parts[-2:])
            if tail2 in _TWO_LEVEL_SUFFIXES and len(parts) >= 3:
                return ".".join(parts[-3:])
            return tail2

        return fallback


def fetch_bytes(urls: list[str], label: str, timeout: int = 60) -> tuple[str, bytes]:
    errors = []
    for url in urls:
        req = urllib.request.Request(url, headers=HEADERS)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    errors.append(f"{url} -> HTTP {resp.status}")
                    continue
                data = resp.read()
                print(f"[OK] {label}: {url} ({len(data)} bytes)")
                return url, data
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            errors.append(f"{url} -> {exc}")
    raise RuntimeError(f"All mirrors failed for {label}:\n  " + "\n  ".join(errors))


def load_top1m_ranks(zip_bytes: bytes) -> dict[str, int]:
    ranks: dict[str, int] = {}
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        csv_names = [n for n in zf.namelist() if n.endswith(".csv")]
        if not csv_names:
            raise RuntimeError("No CSV found inside top-1m.csv.zip")
        with zf.open(csv_names[0]) as fh:
            text_stream = io.TextIOWrapper(fh, encoding="utf-8", errors="replace")
            reader = csv.reader(text_stream)
            for row in reader:
                if not row or len(row) < 2:
                    continue
                if row[0].strip().lower() in ("rank", "ranking"):
                    continue
                try:
                    rank_val = int(row[0].strip())
                    domain_val = row[1].strip().lower().rstrip(".")
                    if domain_val:
                        ranks[domain_val] = rank_val
                except ValueError:
                    continue
    return ranks


def build_geosite(dnsmasq_text: str, ranks: dict[str, int], extract_root) -> tuple[list[str], int]:
    seen: dict[str, int] = {}
    excluded_count = 0

    for raw in dnsmasq_text.splitlines():
        line = raw.strip()
        if not line.startswith("server=/"):
            continue
        parts = line.split("/")
        if len(parts) < 3:
            continue
        domain = parts[1].strip().lower().rstrip(".")
        if not domain:
            continue
        if is_excluded(domain):
            excluded_count += 1
            continue
        if domain.endswith(".in-addr.arpa") or domain.endswith(".ip6.arpa"):
            continue
        try:
            ipaddress.ip_address(domain)
            continue
        except ValueError:
            pass

        root = extract_root(domain)
        if not root or is_excluded(root):
            excluded_count += 1
            continue
        if root in ranks:
            if root not in seen or ranks[root] < seen[root]:
                seen[root] = ranks[root]

    manual_list: list[str] = []
    manual_seen: set[str] = set()
    for d in MANUAL_DOMAINS:
        dl = d.strip().lower().rstrip(".")
        if dl and dl not in manual_seen:
            manual_seen.add(dl)
            manual_list.append(dl)

    ordered = list(manual_list)
    for root in sorted(seen.keys(), key=lambda x: (seen[x], x)):
        if root not in manual_seen:
            ordered.append(root)

    return ordered, excluded_count


def main() -> int:
    parser = argparse.ArgumentParser(description="Build geosite.list")
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "geosite.list")
    parser.add_argument("--mrs-input", type=pathlib.Path, default=None, help="Optional Mihomo domain text output")
    args = parser.parse_args()

    _, dnsmasq_bytes = fetch_bytes(DNSMASQ_CHINA_URLS, "dnsmasq-china-list")
    dnsmasq_text = dnsmasq_bytes.decode("utf-8", errors="replace")
    if "<html" in dnsmasq_text[:1024].lower():
        raise RuntimeError("dnsmasq-china-list returned HTML")

    _, zip_bytes = fetch_bytes(UMBRELLA_TOP1M_URLS, "Umbrella Top 1M")
    ranks = load_top1m_ranks(zip_bytes)
    if len(ranks) < 500_000:
        raise RuntimeError(f"Umbrella Top 1M count unexpectedly low: {len(ranks)}")

    extract_root = make_root_extractor()
    domains, excluded_count = build_geosite(dnsmasq_text, ranks, extract_root)

    if len(domains) < 3000:
        raise RuntimeError(f"[GUARD] Filtered geosite count too low: {len(domains)}")

    out_lines = [f"DOMAIN-SUFFIX,{d}" for d in domains]
    args.output.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")
    print(f"[DONE] geosite: {len(domains)} domains (excluded {excluded_count}) -> {args.output}")

    if args.mrs_input:
        args.mrs_input.parent.mkdir(parents=True, exist_ok=True)
        mrs_lines = [f"+.{d}" for d in domains]
        args.mrs_input.write_text("\n".join(mrs_lines) + "\n", encoding="utf-8", newline="\n")
        print(f"[DONE] geosite mrs input: {len(mrs_lines)} entries -> {args.mrs_input}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
