#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sync upstream rulesets, merge local `white.list` and `adblock.list`,
and emit unified `rules/*.list` (+ synchronized `adblock.yaml` & `manifest.json`).

Pure Python stdlib.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
MANIFEST_PATH = RULES_DIR / "manifest.json"

SUKKA_MIRRORS = [
    "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/{rel}",
    "https://ruleset.skk.moe/{rel}",
    "https://ruleset-mirror.skk.moe/{rel}",
    "https://gitlab.com/SukkaW/ruleset.skk.moe/-/raw/master/{rel}",
]

APPLE_CHINA_URLS = [
    "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/apple.china.conf",
    "https://cdn.jsdelivr.net/gh/felixonmars/dnsmasq-china-list@master/apple.china.conf",
]

# Full Apple IPv6 /32 allocations (covers all 4 APNs /48 ranges from Apple doc)
APPLE_IPV6_CIDRS = [
    "2403:300::/32",
    "2620:149::/32",
    "2a01:b740::/32",
]

# Extra Apple domains to ensure complete global coverage
APPLE_EXTRA_SUFFIXES = [
    "mzstatic.com",
]
APPLE_EXTRA_DOMAINS = [
    "tv.applemusic.com",
]
APPLE_CDN_EXCLUDES = {
    "apps.apple.com",
    "push.apple.com",
}

# Extra router domains missing from Sukka non_ip/lan.conf
LAN_EXTRA_SUFFIXES = [
    "miwifi.com",
]

# Publicly resolvable non-router domains to omit from Lan.list
LAN_EXCLUDE_DOMAINS = {
    "plex.direct",
    "ui.direct",
}

# Extra standard reserved IP ranges (explicitly NOT including 198.18.0.0/15 Fake-IP!)
LAN_EXTRA_IPV4 = [
    "240.0.0.0/4",
    "255.255.255.255/32",
]
LAN_EXTRA_IPV6 = [
    "ff00::/8",
    "::/128",
]

# Extra AI domains & Android app processes merged into rules/AI.list
AI_EXTRA_SUFFIXES = [
    "oaiusercontent.com",
    "claudeusercontent.com",
]
AI_EXTRA_PROCESSES = [
    "ai.perplexity.app.android",
    "com.anthropic.claude",
    "com.openai.chatgpt",
]

# Minimum expected rule counts for safety circuit-breaker
SUKKA_SOURCES: dict[str, int] = {
    "List/domainset/reject.conf": 80_000,
    "List/non_ip/reject.conf": 200,
    "List/non_ip/reject-drop.conf": 15,
    "List/non_ip/reject-no-drop.conf": 20,
    "List/ip/reject.conf": 300,
    "List/non_ip/apple_services.conf": 15,
    "List/non_ip/apple_cn.conf": 5,
    "List/non_ip/apple_intelligence.conf": 3,
    "List/ip/apple_services.conf": 5,
    "List/non_ip/lan.conf": 30,
    "List/ip/lan.conf": 8,
    "List/non_ip/ai.conf": 30,
    "List/ip/ai.conf": 50,
}

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; Energetic3906-rule-builder/1.0)",
}


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def norm_domain(d: str) -> str:
    return d.strip().lower().rstrip(".").lstrip(".")


def strip_inline_comment(line: str) -> str:
    m = re.search(r"\s+#", line)
    if m:
        return line[:m.start()].strip()
    return line.strip()


def fetch_text_with_failover(urls: list[str], label: str, min_rules: int, is_domainset: bool = False, timeout: int = 30) -> tuple[str, str, int]:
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
                    errors.append(f"{url} -> received HTML instead of rules")
                    continue
                count = count_effective_rules(body, is_domainset=is_domainset)
                if count < min_rules:
                    errors.append(f"{url} -> too few rules ({count} < {min_rules})")
                    continue
                print(f"[OK] {label}: {url} ({count} rules)")
                return url, body, count
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            errors.append(f"{url} -> {exc}")
    raise RuntimeError(f"All mirrors failed for {label}:\n  " + "\n  ".join(errors))


def count_effective_rules(text: str, is_domainset: bool = False) -> int:
    n = 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";") or s.startswith("//"):
            continue
        if is_domainset:
            n += 1
        elif "," in s or s.startswith("server=/"):
            n += 1
    return n


def parse_domainset(text: str) -> tuple[set[str], set[str]]:
    domains: set[str] = set()
    suffixes: set[str] = set()
    for raw in text.splitlines():
        s = strip_inline_comment(raw)
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if s.startswith("+."):
            d = norm_domain(s[2:])
            if d:
                suffixes.add(d)
        elif s.startswith("."):
            d = norm_domain(s[1:])
            if d:
                suffixes.add(d)
        else:
            d = norm_domain(s)
            if d:
                domains.add(d)
    return domains, suffixes


def parse_classical(text: str) -> list[tuple[str, str, list[str]]]:
    """Return list of (RULE_TYPE, value, extra_flags)."""
    rules: list[tuple[str, str, list[str]]] = []
    for raw in text.splitlines():
        s = strip_inline_comment(raw)
        if not s or s.startswith("#") or s.startswith(";") or s.startswith("//"):
            continue
        if "," not in s:
            continue
        rtype, rest = s.split(",", 1)
        rtype = rtype.strip().upper()
        rest = rest.strip()
        if rtype in ("AND", "OR", "NOT"):
            rules.append((rtype, rest, []))
            continue
        if rtype in ("URL-REGEX", "DOMAIN-REGEX", "PROCESS-PATH-REGEX"):
            rules.append((rtype, rest, []))
            continue
        parts = [p.strip() for p in rest.split(",")]
        val = parts[0]
        flags = [p.lower() for p in parts[1:] if p]
        rules.append((rtype, val, flags))
    return rules


def parse_apple_china(text: str) -> set[str]:
    suffixes: set[str] = set()
    for raw in text.splitlines():
        s = raw.strip()
        if not s.startswith("server=/"):
            continue
        parts = s.split("/")
        if len(parts) < 3:
            continue
        d = norm_domain(parts[1])
        if not d:
            continue
        if any(d == ex or d.endswith("." + ex) for ex in APPLE_CDN_EXCLUDES):
            continue
        suffixes.add(d)
    return suffixes


def convert_domain_url_regex_to_wildcard(pattern: str) -> str | None:
    """
    Convert domain-only URL-REGEX entries like `.*-default\\.ixigua\\.com`
    into universal DOMAIN-WILDCARD syntax. Return None for true HTTP URL regexes.
    """
    p = pattern.strip()
    if "/" in p or p.lower().startswith("^http") or p.lower().startswith("http"):
        return None
    # Strip optional anchors
    if p.startswith("^"):
        p = p[1:]
    if p.endswith("$"):
        p = p[:-1]
    # Replace regex constructs common in domain regexes
    p = p.replace(".*", "*").replace(r"\.", ".")
    # Ensure only valid domain wildcard chars remain
    if not re.fullmatch(r"[a-zA-Z0-9.*?\-]+", p):
        return None
    return p.lower()


def domain_covered(d: str, doms: set[str], sufs: set[str]) -> bool:
    d = norm_domain(d)
    if d in doms or d in sufs:
        return True
    idx = d.find(".")
    while idx != -1:
        if d[idx + 1:] in sufs:
            return True
        idx = d.find(".", idx + 1)
    return False


def suffix_parent_covered(s: str, sufs: set[str]) -> bool:
    s = norm_domain(s)
    idx = s.find(".")
    while idx != -1:
        if s[idx + 1:] in sufs:
            return True
        idx = s.find(".", idx + 1)
    return False


def dedupe_domains(doms: set[str], sufs: set[str]) -> tuple[set[str], set[str]]:
    clean_sufs = {norm_domain(s) for s in sufs if norm_domain(s)}
    minimal_sufs = {s for s in clean_sufs if not suffix_parent_covered(s, clean_sufs)}
    clean_doms = {
        norm_domain(d) for d in doms
        if norm_domain(d) and not domain_covered(d, set(), minimal_sufs)
    }
    return clean_doms, minimal_sufs


def is_whitelisted_domain_or_suffix(entry: str, is_suffix: bool, w_doms: set[str], w_sufs: set[str]) -> bool:
    e = norm_domain(entry)
    # 1. Entry itself is whitelisted or subdomain of a whitelisted suffix
    if domain_covered(e, w_doms, w_sufs):
        return True
    # 2. If entry is a suffix, ensure it does NOT swallow any whitelisted domain/suffix
    if is_suffix:
        for w in w_doms | w_sufs:
            if w == e or w.endswith("." + e):
                return True
    return False


def format_header(title: str, description: str, count: int, sources: list[str], license_note: str, timestamp: str) -> str:
    lines = [
        "#########################################",
        f"# {title}",
        f"# {description}",
        f"# Updated: {timestamp}",
        f"# Total: {count}",
        "# Sources:",
    ]
    for src in sources:
        lines.append(f"#   - {src}")
    if license_note:
        lines.append(f"# License: {license_note}")
    lines.append("#########################################")
    return "\n".join(lines) + "\n"


def write_list(
    path: pathlib.Path,
    body_lines: list[str],
    title: str,
    description: str,
    sources: list[str],
    license_note: str,
    timestamp: str,
    manifest_outputs: dict[str, Any],
) -> None:
    hdr = format_header(title, description, len(body_lines), sources, license_note, timestamp)
    body_text = "\n".join(body_lines) + ("\n" if body_lines else "")
    full_text = hdr + body_text
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(full_text, encoding="utf-8", newline="\n")
    manifest_outputs[path.name] = {
        "count": len(body_lines),
        "sha256": sha256_text(body_text),
    }
    print(f"[WRITE] {path.relative_to(ROOT)}: {len(body_lines)} rules")


def sort_rule_lines(lines: list[str]) -> list[str]:
    order = {
        "DOMAIN": 0,
        "DOMAIN-SUFFIX": 1,
        "DOMAIN-KEYWORD": 2,
        "DOMAIN-WILDCARD": 3,
        "AND": 4,
        "OR": 4,
        "NOT": 4,
        "PROCESS-NAME": 5,
        "IP-CIDR": 6,
        "IP-CIDR6": 7,
        "IP-ASN": 8,
    }

    def key(line: str) -> tuple[int, str]:
        rtype = line.split(",", 1)[0].upper()
        return (order.get(rtype, 99), line.lower())

    return sorted(set(lines), key=key)


def load_previous_manifest() -> dict[str, Any]:
    if not MANIFEST_PATH.exists():
        return {}
    try:
        return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync Sukka rulesets and build unified rules/*.list")
    parser.add_argument("--mrs-staging", type=pathlib.Path, default=None, help="Optional staging dir for mihomo convert-ruleset inputs")
    parser.add_argument("--no-drop-guard", action="store_true", help="Disable relative 70%% drop guard against previous manifest")
    args = parser.parse_args()

    prev_manifest = load_previous_manifest()
    prev_sources = prev_manifest.get("sources", {})
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Fetch Sukka upstream files via 4-tier failover
    fetched: dict[str, str] = {}
    manifest_sources: dict[str, Any] = {}
    fetch_failures: list[str] = []

    for rel, min_cnt in SUKKA_SOURCES.items():
        urls = [tpl.format(rel=rel) for tpl in SUKKA_MIRRORS]
        is_ds = "/domainset/" in rel
        try:
            hit_url, body, cnt = fetch_text_with_failover(urls, rel, min_cnt, is_domainset=is_ds)
            prev_cnt = prev_sources.get(rel, {}).get("count", 0)
            if not args.no_drop_guard and prev_cnt > 0 and cnt < int(prev_cnt * 0.7):
                fetch_failures.append(f"{rel}: count dropped {prev_cnt} -> {cnt} (<70%)")
                print(f"[GUARD] {rel} dropped sharply ({prev_cnt} -> {cnt}), refusing update")
                continue
            fetched[rel] = body
            manifest_sources[rel] = {"url": hit_url, "count": cnt, "sha256": sha256_text(body)}
        except RuntimeError as exc:
            fetch_failures.append(str(exc))
            print(f"[ERROR] {exc}")

    # 2. Fetch Apple China CDN directly from felixonmars/dnsmasq-china-list (fallback: Sukka apple_cdn)
    apple_cdn_sufs: set[str] = set()
    apple_cdn_source = ""
    try:
        hit_url, apple_china_text, cnt = fetch_text_with_failover(APPLE_CHINA_URLS, "apple.china.conf", min_rules=80)
        apple_cdn_sufs = parse_apple_china(apple_china_text)
        apple_cdn_source = hit_url
        manifest_sources["apple.china.conf"] = {"url": hit_url, "count": len(apple_cdn_sufs), "sha256": sha256_text(apple_china_text)}
    except RuntimeError as exc:
        print(f"[WARN] Direct apple.china.conf failed: {exc}; falling back to Sukka apple_cdn.conf")
        fb_urls = [tpl.format(rel="List/domainset/apple_cdn.conf") for tpl in SUKKA_MIRRORS]
        hit_url, fb_text, _ = fetch_text_with_failover(fb_urls, "List/domainset/apple_cdn.conf", min_rules=80, is_domainset=True)
        fb_doms, fb_sufs = parse_domainset(fb_text)
        apple_cdn_sufs = {d for d in (fb_doms | fb_sufs) if not any(d == ex or d.endswith("." + ex) for ex in APPLE_CDN_EXCLUDES)}
        apple_cdn_source = hit_url
        manifest_sources["apple_cdn_fallback"] = {"url": hit_url, "count": len(apple_cdn_sufs), "sha256": sha256_text(fb_text)}

    # 3. Parse local single-source-of-truth files (`white.list` and `adblock.list`)
    white_rules = parse_classical((ROOT / "white.list").read_text(encoding="utf-8"))
    w_doms = {norm_domain(v) for t, v, _ in white_rules if t == "DOMAIN"}
    w_sufs = {norm_domain(v) for t, v, _ in white_rules if t == "DOMAIN-SUFFIX"}
    w_procs = {v for t, v, _ in white_rules if t == "PROCESS-NAME"}
    print(f"[INFO] white.list: {len(w_doms)} DOMAIN, {len(w_sufs)} DOMAIN-SUFFIX, {len(w_procs)} PROCESS-NAME")

    ad_rules = parse_classical((ROOT / "adblock.list").read_text(encoding="utf-8"))
    ad_doms: set[str] = set()
    ad_sufs: set[str] = set()
    ad_other: list[str] = []
    ad_yaml_payload: list[str] = []

    for rtype, val, flags in ad_rules:
        if rtype == "DOMAIN":
            d = norm_domain(val)
            if d and not is_whitelisted_domain_or_suffix(d, False, w_doms, w_sufs):
                ad_doms.add(d)
                ad_yaml_payload.append(f"DOMAIN,{d}")
        elif rtype == "DOMAIN-SUFFIX":
            d = norm_domain(val)
            if d and not is_whitelisted_domain_or_suffix(d, True, w_doms, w_sufs):
                ad_sufs.add(d)
                ad_yaml_payload.append(f"DOMAIN-SUFFIX,{d}")
        elif rtype == "DOMAIN-KEYWORD":
            kw = val.strip().lower()
            if kw:
                line = f"DOMAIN-KEYWORD,{kw}"
                ad_other.append(line)
                ad_yaml_payload.append(line)
        elif rtype == "DOMAIN-WILDCARD":
            wc = val.strip().lower()
            if wc:
                line = f"DOMAIN-WILDCARD,{wc}"
                ad_other.append(line)
                ad_yaml_payload.append(line)
        elif rtype == "URL-REGEX":
            wc = convert_domain_url_regex_to_wildcard(val)
            if wc:
                line = f"DOMAIN-WILDCARD,{wc}"
                ad_other.append(line)
                ad_yaml_payload.append(line)
            else:
                print(f"[SKIP] HTTP URL-REGEX (Surge MITM only) omitted from universal list: {val}")
        elif rtype in ("AND", "OR", "NOT"):
            if "PROTOCOL," in val.upper():
                print(f"[SKIP] PROTOCOL-based composite rule omitted from universal list: {rtype},{val}")
                continue
            line = f"{rtype},{val}"
            ad_other.append(line)
            ad_yaml_payload.append(line)
        elif rtype == "PROCESS-NAME":
            if val not in w_procs:
                line = f"PROCESS-NAME,{val}"
                ad_other.append(line)
                ad_yaml_payload.append(line)
        elif rtype in ("IP-CIDR", "IP-CIDR6"):
            net = ipaddress.ip_network(val.strip(), strict=False)
            canon_type = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
            line = f"{canon_type},{net},no-resolve"
            ad_other.append(line)
            ad_yaml_payload.append(line)
        else:
            print(f"[SKIP] Unsupported rule type in adblock.list: {rtype},{val}")

    manifest_outputs: dict[str, Any] = dict(prev_manifest.get("outputs", {}))

    # Synchronize rules/adblock.yaml from adblock.list (transition compatibility, 0 drift)
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    ad_yaml_sorted = sort_rule_lines(ad_yaml_payload)
    yaml_text = "payload:\n" + "".join(f"  - {item}\n" for item in ad_yaml_sorted)
    (RULES_DIR / "adblock.yaml").write_text(yaml_text, encoding="utf-8", newline="\n")
    print(f"[WRITE] rules/adblock.yaml: {len(ad_yaml_sorted)} rules (auto-synced from adblock.list)")

    # Helper to check required group keys
    def have_all(keys: list[str]) -> bool:
        return all(k in fetched for k in keys)

    # 4. Build Reject group
    reject_keys = [
        "List/domainset/reject.conf",
        "List/non_ip/reject.conf",
        "List/non_ip/reject-drop.conf",
        "List/non_ip/reject-no-drop.conf",
        "List/ip/reject.conf",
    ]
    reject_ds_doms_final: set[str] = set()
    reject_ds_sufs_final: set[str] = set()

    if have_all(reject_keys):
        # 4a. Reject_Drop.list
        drop_lines: list[str] = []
        for rtype, val, flags in parse_classical(fetched["List/non_ip/reject-drop.conf"]):
            if rtype == "URL-REGEX" or "PROTOCOL," in val.upper():
                continue
            if rtype == "DOMAIN" and is_whitelisted_domain_or_suffix(val, False, w_doms, w_sufs):
                continue
            if rtype == "DOMAIN-SUFFIX" and is_whitelisted_domain_or_suffix(val, True, w_doms, w_sufs):
                continue
            suffix_flags = ("," + ",".join(flags)) if flags else ""
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
                drop_lines.append(f"{rtype},{norm_domain(val)}{suffix_flags}")
            elif rtype in ("DOMAIN-KEYWORD", "DOMAIN-WILDCARD"):
                drop_lines.append(f"{rtype},{val.lower()}{suffix_flags}")
            else:
                drop_lines.append(f"{rtype},{val}{suffix_flags}")
        drop_lines = sort_rule_lines(drop_lines)
        write_list(
            RULES_DIR / "Reject_Drop.list",
            drop_lines,
            "Reject_Drop",
            "High-frequency telemetry (REJECT-DROP).",
            ["SukkaW/Surge List/non_ip/reject-drop.conf", "white.list"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )

        # 4b. Reject_NoDrop.list (drop PROTOCOL,UDP composite rule for cross-client compatibility)
        nodrop_lines: list[str] = []
        nd_doms: set[str] = set()
        nd_sufs: set[str] = set()
        for rtype, val, flags in parse_classical(fetched["List/non_ip/reject-no-drop.conf"]):
            if rtype == "URL-REGEX" or "PROTOCOL," in val.upper():
                continue
            if rtype == "DOMAIN":
                d = norm_domain(val)
                if is_whitelisted_domain_or_suffix(d, False, w_doms, w_sufs):
                    continue
                nd_doms.add(d)
                nodrop_lines.append(f"DOMAIN,{d}")
            elif rtype == "DOMAIN-SUFFIX":
                d = norm_domain(val)
                if is_whitelisted_domain_or_suffix(d, True, w_doms, w_sufs):
                    continue
                nd_sufs.add(d)
                nodrop_lines.append(f"DOMAIN-SUFFIX,{d}")
            elif rtype in ("DOMAIN-KEYWORD", "DOMAIN-WILDCARD"):
                nodrop_lines.append(f"{rtype},{val.lower()}")
            else:
                nodrop_lines.append(f"{rtype},{val}")
        nodrop_lines = sort_rule_lines(nodrop_lines)
        write_list(
            RULES_DIR / "Reject_NoDrop.list",
            nodrop_lines,
            "Reject_NoDrop",
            "PCDN blocking ruleset (REJECT-NO-DROP).",
            ["SukkaW/Surge List/non_ip/reject-no-drop.conf", "white.list"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )

        # 4c. Reject.list (pure DOMAIN + DOMAIN-SUFFIX, merged with adblock.list, minus white.list & Reject_NoDrop conflicts)
        sk_doms, sk_sufs = parse_domainset(fetched["List/domainset/reject.conf"])
        raw_doms = (sk_doms | ad_doms)
        raw_sufs = (sk_sufs | ad_sufs)

        filtered_doms = {
            d for d in raw_doms
            if not is_whitelisted_domain_or_suffix(d, False, w_doms, w_sufs)
            and not domain_covered(d, nd_doms, nd_sufs)
        }
        filtered_sufs = {
            s for s in raw_sufs
            if not is_whitelisted_domain_or_suffix(s, True, w_doms, w_sufs)
            and not domain_covered(s, nd_doms, nd_sufs)
            and not any(ns == s or ns.endswith("." + s) for ns in (nd_doms | nd_sufs))
        }
        reject_ds_doms_final, reject_ds_sufs_final = dedupe_domains(filtered_doms, filtered_sufs)
        reject_lines = [f"DOMAIN,{d}" for d in sorted(reject_ds_doms_final)] + [
            f"DOMAIN-SUFFIX,{s}" for s in sorted(reject_ds_sufs_final)
        ]
        write_list(
            RULES_DIR / "Reject.list",
            reject_lines,
            "Reject",
            "Adblock domain ruleset.",
            ["SukkaW/Surge List/domainset/reject.conf", "adblock.list", "white.list"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )

        # 4d. Reject_Rules.list (keywords/wildcards/processes/HTTPDNS no-resolve IPs + non-overlapping forced domains)
        rr_lines: list[str] = list(ad_other)
        for rtype, val, flags in parse_classical(fetched["List/non_ip/reject.conf"]):
            if rtype == "URL-REGEX" or "PROTOCOL," in val.upper():
                continue
            if rtype == "DOMAIN":
                d = norm_domain(val)
                if is_whitelisted_domain_or_suffix(d, False, w_doms, w_sufs):
                    continue
                if domain_covered(d, nd_doms, nd_sufs):
                    continue
                if domain_covered(d, reject_ds_doms_final, reject_ds_sufs_final):
                    continue
                rr_lines.append(f"DOMAIN,{d}")
            elif rtype == "DOMAIN-SUFFIX":
                s = norm_domain(val)
                if is_whitelisted_domain_or_suffix(s, True, w_doms, w_sufs):
                    continue
                if domain_covered(s, nd_doms, nd_sufs):
                    continue
                if domain_covered(s, reject_ds_doms_final, reject_ds_sufs_final):
                    continue
                rr_lines.append(f"DOMAIN-SUFFIX,{s}")
            elif rtype in ("DOMAIN-KEYWORD", "DOMAIN-WILDCARD"):
                rr_lines.append(f"{rtype},{val.lower()}")
            elif rtype == "PROCESS-NAME":
                if val not in w_procs:
                    rr_lines.append(f"PROCESS-NAME,{val}")
            elif rtype in ("IP-CIDR", "IP-CIDR6"):
                net = ipaddress.ip_network(val.strip(), strict=False)
                canon_type = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
                rr_lines.append(f"{canon_type},{net},no-resolve")
            else:
                suffix_flags = ("," + ",".join(flags)) if flags else ""
                rr_lines.append(f"{rtype},{val}{suffix_flags}")
        rr_lines = sort_rule_lines(rr_lines)
        write_list(
            RULES_DIR / "Reject_Rules.list",
            rr_lines,
            "Reject_Rules",
            "Keywords, wildcards, processes, and no-resolve IPs.",
            ["SukkaW/Surge List/non_ip/reject.conf", "adblock.list", "white.list"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )

        # 4e. Reject_IP.list (triggers DNS resolution; place in bottom IP section)
        rip_lines: list[str] = []
        for rtype, val, flags in parse_classical(fetched["List/ip/reject.conf"]):
            if rtype in ("IP-CIDR", "IP-CIDR6"):
                net = ipaddress.ip_network(val.strip(), strict=False)
                canon_type = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
                rip_lines.append(f"{canon_type},{net}")
            elif rtype == "IP-ASN":
                rip_lines.append(f"IP-ASN,{val.strip()}")
        rip_lines = sort_rule_lines(rip_lines)
        write_list(
            RULES_DIR / "Reject_IP.list",
            rip_lines,
            "Reject_IP",
            "Rejected IPs and ASNs.",
            ["SukkaW/Surge List/ip/reject.conf"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )
    else:
        print("[WARN] Skipping Reject group update due to incomplete upstream fetch; keeping existing files.")

    # 5. Build Apple group (Full all-in-one Apple.list + optional Apple_AI.list & Apple_CN.list)
    apple_keys = [
        "List/non_ip/apple_services.conf",
        "List/non_ip/apple_cn.conf",
        "List/non_ip/apple_intelligence.conf",
        "List/ip/apple_services.conf",
    ]
    if have_all(apple_keys):
        ap_doms: set[str] = set(APPLE_EXTRA_DOMAINS)
        ap_sufs: set[str] = set(APPLE_EXTRA_SUFFIXES) | set(apple_cdn_sufs)
        ap_procs: set[str] = set()
        ap_v4: set[str] = set()
        ap_v6: set[str] = set(APPLE_IPV6_CIDRS)

        apple_ai_lines: list[str] = []
        apple_cn_lines: list[str] = []

        for rel in ("List/non_ip/apple_services.conf", "List/non_ip/apple_cn.conf", "List/non_ip/apple_intelligence.conf"):
            for rtype, val, flags in parse_classical(fetched[rel]):
                if rtype == "DOMAIN":
                    d = norm_domain(val)
                    ap_doms.add(d)
                    if rel.endswith("apple_intelligence.conf"):
                        apple_ai_lines.append(f"DOMAIN,{d}")
                    elif rel.endswith("apple_cn.conf"):
                        apple_cn_lines.append(f"DOMAIN,{d}")
                elif rtype == "DOMAIN-SUFFIX":
                    s = norm_domain(val)
                    ap_sufs.add(s)
                    if rel.endswith("apple_intelligence.conf"):
                        apple_ai_lines.append(f"DOMAIN-SUFFIX,{s}")
                    elif rel.endswith("apple_cn.conf"):
                        apple_cn_lines.append(f"DOMAIN-SUFFIX,{s}")
                elif rtype == "PROCESS-NAME":
                    ap_procs.add(val)

        for rtype, val, _ in parse_classical(fetched["List/ip/apple_services.conf"]):
            if rtype == "IP-CIDR":
                net = ipaddress.ip_network(val.strip(), strict=False)
                ap_v4.add(str(net))

        clean_ap_doms, clean_ap_sufs = dedupe_domains(ap_doms, ap_sufs)
        apple_lines = sort_rule_lines(
            [f"DOMAIN,{d}" for d in clean_ap_doms]
            + [f"DOMAIN-SUFFIX,{s}" for s in clean_ap_sufs]
            + [f"PROCESS-NAME,{p}" for p in ap_procs]
            + [f"IP-CIDR,{c},no-resolve" for c in sorted(ap_v4, key=lambda x: ipaddress.ip_network(x))]
            + [f"IP-CIDR6,{c},no-resolve" for c in sorted(ap_v6, key=lambda x: ipaddress.ip_network(x))]
        )

        write_list(
            RULES_DIR / "Apple.list",
            apple_lines,
            "Apple",
            "Apple all-in-one ruleset.",
            [
                "SukkaW/Surge",
                "felixonmars/dnsmasq-china-list",
            ],
            "AGPL-3.0 / WTFPL",
            now_iso,
            manifest_outputs,
        )
        write_list(
            RULES_DIR / "Apple_AI.list",
            sort_rule_lines(apple_ai_lines),
            "Apple_AI",
            "Apple Intelligence ruleset.",
            ["SukkaW/Surge List/non_ip/apple_intelligence.conf"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )
        write_list(
            RULES_DIR / "Apple_CN.list",
            sort_rule_lines(apple_cn_lines),
            "Apple_CN",
            "Apple China mainland services.",
            ["SukkaW/Surge List/non_ip/apple_cn.conf"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )
    else:
        print("[WARN] Skipping Apple group update due to incomplete upstream fetch; keeping existing files.")

    # 6. Build LAN group
    lan_ip_lines_clean: list[str] = []
    if have_all(["List/non_ip/lan.conf", "List/ip/lan.conf"]):
        lan_doms: set[str] = set()
        lan_sufs: set[str] = set(LAN_EXTRA_SUFFIXES)
        for rtype, val, _ in parse_classical(fetched["List/non_ip/lan.conf"]):
            d = norm_domain(val)
            if d in LAN_EXCLUDE_DOMAINS:
                continue
            if rtype == "DOMAIN":
                lan_doms.add(d)
            elif rtype == "DOMAIN-SUFFIX":
                lan_sufs.add(d)
        clean_lan_doms, clean_lan_sufs = dedupe_domains(lan_doms, lan_sufs)
        lan_lines = sort_rule_lines(
            [f"DOMAIN,{d}" for d in clean_lan_doms] + [f"DOMAIN-SUFFIX,{s}" for s in clean_lan_sufs]
        )
        write_list(
            RULES_DIR / "Lan.list",
            lan_lines,
            "Lan",
            "LAN and reserved domains.",
            ["SukkaW/Surge List/non_ip/lan.conf"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )

        lan_v4: set[str] = set(LAN_EXTRA_IPV4)
        lan_v6: set[str] = set(LAN_EXTRA_IPV6)
        for rtype, val, _ in parse_classical(fetched["List/ip/lan.conf"]):
            net = ipaddress.ip_network(val.strip(), strict=False)
            if net.version == 4:
                # Explicitly avoid Fake-IP 198.18.0.0/15
                if net.overlaps(ipaddress.ip_network("198.18.0.0/15")):
                    continue
                lan_v4.add(str(net))
            else:
                lan_v6.add(str(net))
        lan_ip_lines_clean = (
            [str(n) for n in sorted((ipaddress.ip_network(x) for x in lan_v4), key=lambda n: (int(n.network_address), n.prefixlen))]
            + [str(n) for n in sorted((ipaddress.ip_network(x) for x in lan_v6), key=lambda n: (int(n.network_address), n.prefixlen))]
        )
        lan_ip_rules = [
            f"{'IP-CIDR' if ipaddress.ip_network(c).version == 4 else 'IP-CIDR6'},{c}"
            for c in lan_ip_lines_clean
        ]
        write_list(
            RULES_DIR / "Lan_IP.list",
            lan_ip_rules,
            "Lan_IP",
            "Private and reserved IPv4/IPv6 ranges.",
            ["SukkaW/Surge List/ip/lan.conf"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )
    else:
        print("[WARN] Skipping LAN group update due to incomplete upstream fetch; keeping existing files.")

    # 6b. Build AI group (unified universal AI.list; all IP/ASN carry no-resolve)
    if have_all(["List/non_ip/ai.conf", "List/ip/ai.conf"]):
        ai_doms: set[str] = set()
        ai_sufs: set[str] = set(AI_EXTRA_SUFFIXES)
        ai_other: list[str] = []
        ai_procs: set[str] = set(AI_EXTRA_PROCESSES)
        ai_v4: set[str] = set()
        ai_v6: set[str] = set()
        ai_asns: set[str] = set()

        for rtype, val, flags in parse_classical(fetched["List/non_ip/ai.conf"]):
            if rtype == "URL-REGEX" or "PROTOCOL," in val.upper():
                continue
            if rtype == "DOMAIN":
                ai_doms.add(norm_domain(val))
            elif rtype == "DOMAIN-SUFFIX":
                ai_sufs.add(norm_domain(val))
            elif rtype in ("DOMAIN-KEYWORD", "DOMAIN-WILDCARD"):
                ai_other.append(f"{rtype},{val.lower()}")
            elif rtype == "PROCESS-NAME":
                ai_procs.add(val)
            elif rtype in ("AND", "OR", "NOT"):
                ai_other.append(f"{rtype},{val}")

        for rtype, val, _ in parse_classical(fetched["List/ip/ai.conf"]):
            if rtype in ("IP-CIDR", "IP-CIDR6"):
                net = ipaddress.ip_network(val.strip(), strict=False)
                if net.version == 4:
                    ai_v4.add(str(net))
                else:
                    ai_v6.add(str(net))
            elif rtype == "IP-ASN":
                ai_asns.add(val.strip())

        clean_ai_doms, clean_ai_sufs = dedupe_domains(ai_doms, ai_sufs)
        ai_lines = sort_rule_lines(
            [f"DOMAIN,{d}" for d in clean_ai_doms]
            + [f"DOMAIN-SUFFIX,{s}" for s in clean_ai_sufs]
            + ai_other
            + [f"PROCESS-NAME,{p}" for p in ai_procs]
            + [f"IP-CIDR,{c},no-resolve" for c in ai_v4]
            + [f"IP-CIDR6,{c},no-resolve" for c in ai_v6]
            + [f"IP-ASN,{a},no-resolve" for a in ai_asns]
        )
        write_list(
            RULES_DIR / "AI.list",
            ai_lines,
            "AI",
            "AI services unified ruleset.",
            ["SukkaW/Surge List/non_ip/ai.conf", "SukkaW/Surge List/ip/ai.conf"],
            "AGPL-3.0",
            now_iso,
            manifest_outputs,
        )
    else:
        print("[WARN] Skipping AI group update due to incomplete upstream fetch; keeping existing files.")

    # 7. Optional MRS staging inputs (for CI `mihomo convert-ruleset`)
    if args.mrs_staging:
        staging: pathlib.Path = args.mrs_staging
        staging.mkdir(parents=True, exist_ok=True)
        if reject_ds_doms_final or reject_ds_sufs_final:
            rej_mrs_lines = sorted(reject_ds_doms_final) + [f"+.{s}" for s in sorted(reject_ds_sufs_final)]
            (staging / "Reject.txt").write_text("\n".join(rej_mrs_lines) + "\n", encoding="utf-8", newline="\n")
            print(f"[STAGE] {staging / 'Reject.txt'}: {len(rej_mrs_lines)} entries")
        if lan_ip_lines_clean:
            (staging / "Lan_IP.txt").write_text("\n".join(lan_ip_lines_clean) + "\n", encoding="utf-8", newline="\n")
            print(f"[STAGE] {staging / 'Lan_IP.txt'}: {len(lan_ip_lines_clean)} entries")
        geosite_path = RULES_DIR / "geosite.list"
        if geosite_path.exists():
            geo_mrs = [
                f"+.{l.split(',', 1)[1].strip().lower()}"
                for l in geosite_path.read_text(encoding="utf-8").splitlines()
                if l.startswith("DOMAIN-SUFFIX,")
            ]
            (staging / "geosite.txt").write_text("\n".join(geo_mrs) + "\n", encoding="utf-8", newline="\n")
            print(f"[STAGE] {staging / 'geosite.txt'}: {len(geo_mrs)} entries")

    # 8. Write manifest.json
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    manifest = {
        "updated_at": now_iso,
        "sources": manifest_sources,
        "outputs": manifest_outputs,
        "warnings": fetch_failures,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"[WRITE] {MANIFEST_PATH.relative_to(ROOT)}")

    if fetch_failures:
        print(f"[WARN] Completed with {len(fetch_failures)} fetch/guard warning(s):")
        for msg in fetch_failures:
            print(f"  - {msg}")
        # Fail if no reject files existed previously and couldn't be built
        if not (RULES_DIR / "Reject.list").exists():
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
