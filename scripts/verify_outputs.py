#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Automated verification suite for all generated rulesets in this repository.
Checks:
- File existence, non-empty, minimum rule counts, no HTML contamination
- Universal syntax (0 URL-REGEX, 0 PROTOCOL, in rules/*.list)
- Zero whitelist leaks across ALL Reject*.list (exact, suffix, keyword, wildcard)
- Zero Reject.list vs Reject_NoDrop.list conflicts
- Zero duplicate pure domains in Reject_Rules.list vs Reject.list
- Apple.list full coverage + all IPs carry no-resolve
- Lan.list / Lan_IP.list coverage + Fake-IP 198.18.0.0/15 strictly absent
- CN IPv4/IPv6 cleanliness (excludes 94.118.188.0/23, 223.118.0.1, 2601:21a0::/28)
- Valid CIDR syntax across all IP rules
- Geosite exclusion logic unit test
- adblock.yaml sync consistency
"""
from __future__ import annotations

import ipaddress
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
sys.path.insert(0, str(ROOT / "scripts"))

import build_geosite  # noqa: E402
import sync_and_build  # noqa: E402


def fail(msg: str, errors: list[str]) -> None:
    print(f"[FAIL] {msg}")
    errors.append(msg)


def ok(msg: str) -> None:
    print(f"[PASS] {msg}")


def read_rules(path: pathlib.Path) -> list[str]:
    return [
        l.strip()
        for l in path.read_text(encoding="utf-8").splitlines()
        if l.strip() and not l.strip().startswith("#")
    ]


def domain_matches_rules(domain: str, rules: list[tuple[str, str, list[str]]]) -> str | None:
    d = domain.strip().lower().rstrip(".")
    for rtype, val, _ in rules:
        v = val.strip().lower().rstrip(".")
        if rtype == "DOMAIN" and d == v:
            return f"DOMAIN,{v}"
        if rtype == "DOMAIN-SUFFIX" and (d == v or d.endswith("." + v)):
            return f"DOMAIN-SUFFIX,{v}"
        if rtype == "DOMAIN-KEYWORD" and v in d:
            return f"DOMAIN-KEYWORD,{v}"
        if rtype == "DOMAIN-WILDCARD":
            pat = "^" + re.escape(v).replace(r"\*", ".*").replace(r"\?", ".") + "$"
            if re.match(pat, d):
                return f"DOMAIN-WILDCARD,{v}"
    return None


def main() -> int:
    errors: list[str] = []

    # 1. File existence, minimum counts, no HTML
    ROOT_OLD_FILES = ("all_cn.txt", "all_cn_ipv6.txt", "CN-ip-cidr.mrs", "Country.mmdb", "geosite.list", "adblock.yaml", "Ai.list")
    leftovers = [f for f in ROOT_OLD_FILES if (ROOT / f).exists()]
    if leftovers:
        fail(f"Legacy auto-built files still in root: {leftovers}", errors)
    else:
        ok("Root directory clean (no legacy auto-built files)")

    expected_mins = {
        RULES_DIR / "Reject_Drop.list": 15,
        RULES_DIR / "Reject_NoDrop.list": 20,
        RULES_DIR / "Reject.list": 100_000,
        RULES_DIR / "Reject_Rules.list": 150,
        RULES_DIR / "Reject_IP.list": 500,
        RULES_DIR / "Apple.list": 60,
        RULES_DIR / "Apple_AI.list": 4,
        RULES_DIR / "Apple_CN.list": 8,
        RULES_DIR / "AI.list": 100,
        RULES_DIR / "Lan.list": 45,
        RULES_DIR / "Lan_IP.list": 15,
        RULES_DIR / "all_cn.txt": 3000,
        RULES_DIR / "all_cn_ipv6.txt": 1000,
        RULES_DIR / "geosite.list": 4000,
        RULES_DIR / "adblock.yaml": 300,
    }
    for path, min_cnt in expected_mins.items():
        if not path.exists():
            fail(f"Missing output file: {path}", errors)
            continue
        text = path.read_text(encoding="utf-8")
        low = text[:1024].lower()
        if "<html" in low or "<!doctype" in low:
            fail(f"HTML contamination detected in {path.name}", errors)
            continue
        if path.suffix == ".yaml":
            cnt = sum(1 for l in text.splitlines() if l.strip().startswith("- "))
        else:
            cnt = len(read_rules(path))
        if cnt < min_cnt:
            fail(f"{path.relative_to(ROOT)} count {cnt} < minimum {min_cnt}", errors)
        else:
            ok(f"{path.relative_to(ROOT)}: {cnt} rules (>= {min_cnt})")

    # 2. Universal syntax check across rules/*.list
    for p in sorted(RULES_DIR.glob("*.list")):
        txt = p.read_text(encoding="utf-8")
        bad_lines = [l for l in txt.splitlines() if not l.startswith("#") and ("URL-REGEX," in l.upper() or "PROTOCOL," in l.upper())]
        if bad_lines:
            fail(f"{p.name} contains incompatible syntax: {bad_lines[:3]}", errors)
        else:
            ok(f"{p.name}: universal syntax clean (0 URL-REGEX, 0 PROTOCOL)")

    # 3. Validate all CIDR syntax in rules/*.list and all_cn*.txt
    cidr_bad = []
    for p in list(sorted(RULES_DIR.glob("*.list"))) + [RULES_DIR / "all_cn.txt", RULES_DIR / "all_cn_ipv6.txt"]:
        if not p.exists():
            continue
        for l in read_rules(p):
            if l.startswith(("IP-CIDR,", "IP-CIDR6,")):
                cidr_str = l.split(",")[1].strip()
                try:
                    ipaddress.ip_network(cidr_str, strict=False)
                except ValueError:
                    cidr_bad.append(f"{p.name}: {l}")
            elif p.name in ("all_cn.txt", "all_cn_ipv6.txt"):
                try:
                    ipaddress.ip_network(l, strict=False)
                except ValueError:
                    cidr_bad.append(f"{p.name}: {l}")
    if cidr_bad:
        fail(f"Invalid CIDRs found: {cidr_bad[:5]}", errors)
    else:
        ok("All IPv4/IPv6 CIDRs are syntactically valid")

    # 4. Whitelist zero-leak check across all Reject*.list
    w_parsed = sync_and_build.parse_classical((ROOT / "white.list").read_text(encoding="utf-8"))
    w_domains = [v.lower() for t, v, _ in w_parsed if t in ("DOMAIN", "DOMAIN-SUFFIX")]
    w_procs = {v for t, v, _ in w_parsed if t == "PROCESS-NAME"}
    leaks = []
    for fname in ("Reject_Drop.list", "Reject_NoDrop.list", "Reject.list", "Reject_Rules.list"):
        parsed = sync_and_build.parse_classical((RULES_DIR / fname).read_text(encoding="utf-8"))
        for wd in w_domains:
            hit = domain_matches_rules(wd, parsed)
            if hit:
                leaks.append(f"{fname}: {wd} matched by {hit}")
        for rtype, val, _ in parsed:
            if rtype == "PROCESS-NAME" and val in w_procs:
                leaks.append(f"{fname}: PROCESS-NAME,{val}")
    if leaks:
        fail(f"Whitelist leaks detected: {leaks}", errors)
    else:
        ok(f"Whitelist zero-leak check passed ({len(w_domains)} domains, {len(w_procs)} processes)")

    # 5. Reject.list vs Reject_NoDrop.list zero overlap + Reject_Rules.list vs Reject.list zero duplicate domains
    rej_parsed = sync_and_build.parse_classical((RULES_DIR / "Reject.list").read_text(encoding="utf-8"))
    rej_doms = {v.lower() for t, v, _ in rej_parsed if t == "DOMAIN"}
    rej_sufs = {v.lower() for t, v, _ in rej_parsed if t == "DOMAIN-SUFFIX"}
    nd_parsed = sync_and_build.parse_classical((RULES_DIR / "Reject_NoDrop.list").read_text(encoding="utf-8"))
    nd_doms = {v.lower() for t, v, _ in nd_parsed if t == "DOMAIN"}
    nd_sufs = {v.lower() for t, v, _ in nd_parsed if t == "DOMAIN-SUFFIX"}
    rr_parsed = sync_and_build.parse_classical((RULES_DIR / "Reject_Rules.list").read_text(encoding="utf-8"))

    nd_conflicts = [
        d for d in (rej_doms | rej_sufs)
        if sync_and_build.domain_covered(d, nd_doms, nd_sufs)
    ]
    if nd_conflicts:
        fail(f"Reject.list shadowed Reject_NoDrop.list items: {nd_conflicts[:10]}", errors)
    else:
        ok("Reject.list vs Reject_NoDrop.list: 0 conflicts")

    rr_dupes = [
        f"{t},{v}" for t, v, _ in rr_parsed
        if t in ("DOMAIN", "DOMAIN-SUFFIX") and sync_and_build.domain_covered(v, rej_doms, rej_sufs)
    ]
    if rr_dupes:
        fail(f"Reject_Rules.list has duplicate domains already in Reject.list: {rr_dupes[:10]}", errors)
    else:
        ok("Reject_Rules.list vs Reject.list: 0 duplicate pure domains")

    bad_kws = [
        f"{t},{v}" for t, v, _ in rr_parsed
        if t == "DOMAIN-KEYWORD" and v.lower() in ("stun", "usage")
    ]
    if bad_kws:
        fail(f"Overly broad keywords still in Reject_Rules.list: {bad_kws}", errors)
    else:
        ok("Reject_Rules.list: no overly broad keywords (stun/usage)")

    # 6. Apple.list full coverage + no-resolve check
    apple_parsed = sync_and_build.parse_classical((RULES_DIR / "Apple.list").read_text(encoding="utf-8"))
    apple_dom_must = [
        "apple-relay.cloudflare.com",
        "apple-relay.fastly-edge.com",
        "cp4.cloudflare.com",
        "store.apple.com",
        "store.apple.com.edgekey.net",
        "mzstatic.com",
        "icloud.com.cn",
        "api.smoot.apple.cn",
        "tv.applemusic.com",
        "apps.apple.com",
        "push.apple.com",
    ]
    apple_miss = [d for d in apple_dom_must if not domain_matches_rules(d, apple_parsed)]
    apple_ips = [(t, v, f) for t, v, f in apple_parsed if t in ("IP-CIDR", "IP-CIDR6")]
    apple_ip_nores_bad = [f"{t},{v},{f}" for t, v, f in apple_ips if "no-resolve" not in f]
    apple_cidrs = {v for _, v, _ in apple_ips}
    if apple_miss or apple_ip_nores_bad or "17.0.0.0/8" not in apple_cidrs or "2403:300::/32" not in apple_cidrs:
        fail(f"Apple.list check failed: miss={apple_miss}, nores_bad={apple_ip_nores_bad}, has_17={('17.0.0.0/8' in apple_cidrs)}, has_v6={('2403:300::/32' in apple_cidrs)}", errors)
    else:
        ok("Apple.list: full coverage & all IPs have no-resolve")

    # 6b. AI.list coverage & no-resolve check
    ai_parsed = sync_and_build.parse_classical((RULES_DIR / "AI.list").read_text(encoding="utf-8"))
    ai_dom_must = [
        "chatgpt.com",
        "api.openai.com",
        "oaiusercontent.com",
        "claude.ai",
        "claude.com",
        "claudeusercontent.com",
        "gemini.google.com",
        "aistudio.google.com",
        "antigravity.google",
        "grok.com",
        "x.ai",
        "cursor.sh",
        "perplexity.ai",
    ]
    ai_miss = [d for d in ai_dom_must if not domain_matches_rules(d, ai_parsed)]
    ai_ip_asn = [(t, v, f) for t, v, f in ai_parsed if t in ("IP-CIDR", "IP-CIDR6", "IP-ASN")]
    ai_nores_bad = [f"{t},{v},{f}" for t, v, f in ai_ip_asn if "no-resolve" not in f]
    ai_asns = {v for t, v, _ in ai_ip_asn if t == "IP-ASN"}
    if ai_miss or ai_nores_bad or "399358" not in ai_asns:
        fail(f"AI.list check failed: miss={ai_miss}, nores_bad={ai_nores_bad[:5]}, has_asn_399358={('399358' in ai_asns)}", errors)
    else:
        ok(f"AI.list: full coverage & all {len(ai_ip_asn)} IP/ASN rules have no-resolve")

    # 7. Lan.list & Lan_IP.list check
    lan_parsed = sync_and_build.parse_classical((RULES_DIR / "Lan.list").read_text(encoding="utf-8"))
    lan_miss = [d for d in ("home.arpa", "internal", "miwifi.com", "local", "router.asus.com", "tplogin.cn") if not domain_matches_rules(d, lan_parsed)]
    lan_unexpected = [d for d in ("ts.net", "localhost.ptlogin2.qq.com", "localhost.work.weixin.qq.com", "plex.direct", "ui.direct") if domain_matches_rules(d, lan_parsed)]
    lan_ip_parsed = sync_and_build.parse_classical((RULES_DIR / "Lan_IP.list").read_text(encoding="utf-8"))
    lan_ip_set = {v for t, v, _ in lan_ip_parsed if t in ("IP-CIDR", "IP-CIDR6")}
    lan_ip_must = {"240.0.0.0/4", "255.255.255.255/32", "ff00::/8", "::/128", "10.0.0.0/8", "192.168.0.0/16"}
    fakeip_net = ipaddress.ip_network("198.18.0.0/15")
    lan_has_fakeip = [v for t, v, _ in lan_ip_parsed if t == "IP-CIDR" and ipaddress.ip_network(v).overlaps(fakeip_net)]
    lan_has_nores = [f"{t},{v}" for t, v, f in lan_ip_parsed if "no-resolve" in f]
    if lan_miss or lan_unexpected or not lan_ip_must.issubset(lan_ip_set) or lan_has_fakeip or lan_has_nores:
        fail(f"LAN check failed: lan_miss={lan_miss}, lan_unexpected={lan_unexpected}, ip_miss={lan_ip_must - lan_ip_set}, fakeip={lan_has_fakeip}, nores={lan_has_nores}", errors)
    else:
        ok("Lan.list & Lan_IP.list: complete reserved blocks, no Fake-IP overlap, no no-resolve")

    # Binary artifacts size checks
    for bpath, min_bytes in ((RULES_DIR / "CN-ip-cidr.mrs", 10_000), (RULES_DIR / "Country.mmdb", 50_000)):
        if not bpath.exists():
            fail(f"Missing binary file: {bpath.relative_to(ROOT)}", errors)
        elif bpath.stat().st_size < min_bytes:
            fail(f"{bpath.relative_to(ROOT)} size {bpath.stat().st_size} < {min_bytes}", errors)
        else:
            ok(f"{bpath.relative_to(ROOT)}: {bpath.stat().st_size} bytes (>= {min_bytes})")

    # 8. CN IP quality check (v4 + v6)
    cn4 = [ipaddress.ip_network(l) for l in read_rules(RULES_DIR / "all_cn.txt")]
    cn6 = [ipaddress.ip_network(l) for l in read_rules(RULES_DIR / "all_cn_ipv6.txt")]
    excl_94 = ipaddress.ip_network("94.118.188.0/23")
    cmi_hk = ipaddress.ip_address("223.118.0.1")
    alidns = ipaddress.ip_address("223.5.5.5")
    us_v6 = ipaddress.ip_network("2601:21a0::/28")

    cn_errs = []
    if any(n.overlaps(excl_94) for n in cn4):
        cn_errs.append("94.118.188.0/23 still present")
    if any(cmi_hk in n for n in cn4):
        cn_errs.append("223.118.0.1 (CMI HK) present")
    if not any(alidns in n for n in cn4):
        cn_errs.append("223.5.5.5 (AliDNS) missing")
    if any(n.overlaps(us_v6) for n in cn6):
        cn_errs.append("2601:21a0::/28 (US ARIN) still present in IPv6")
    if cn_errs:
        fail(f"CN IP quality check failed: {cn_errs}", errors)
    else:
        ok(f"CN IP quality check passed (v4={len(cn4)}, v6={len(cn6)})")

    # 9. Geosite exclusion logic unit test
    must_exclude = ["bigolive.tv", "sub.bigolive.tv", "imolive.tv", "tiktokrow-cdn.com", "microsoft.com", "www.microsoft.com", "foo.top", "bar.wang", "mypikpak.com", "api.deepseek.com"]
    must_keep = ["desktop.com", "qq.com", "taobao.com", "djigate.com", "apple.com.cn"]
    geo_bad = [d for d in must_exclude if not build_geosite.is_excluded(d)] + [d for d in must_keep if build_geosite.is_excluded(d)]
    if geo_bad:
        fail(f"Geosite exclusion logic test failed on: {geo_bad}", errors)
    else:
        ok("Geosite exclusion logic unit test passed")

    # 10. adblock.yaml sync consistency
    ad_list_parsed = sync_and_build.parse_classical((ROOT / "adblock.list").read_text(encoding="utf-8"))
    w_doms_set = {sync_and_build.norm_domain(v) for t, v, _ in w_parsed if t == "DOMAIN"}
    w_sufs_set = {sync_and_build.norm_domain(v) for t, v, _ in w_parsed if t == "DOMAIN-SUFFIX"}
    ad_expected: list[str] = []
    for rtype, val, _ in ad_list_parsed:
        if rtype == "DOMAIN":
            d = sync_and_build.norm_domain(val)
            if d and not sync_and_build.is_whitelisted_domain_or_suffix(d, False, w_doms_set, w_sufs_set):
                ad_expected.append(f"DOMAIN,{d}")
        elif rtype == "DOMAIN-SUFFIX":
            d = sync_and_build.norm_domain(val)
            if d and not sync_and_build.is_whitelisted_domain_or_suffix(d, True, w_doms_set, w_sufs_set):
                ad_expected.append(f"DOMAIN-SUFFIX,{d}")
        elif rtype in ("DOMAIN-KEYWORD", "DOMAIN-WILDCARD"):
            ad_expected.append(f"{rtype},{val.strip().lower()}")
        elif rtype == "URL-REGEX":
            wc = sync_and_build.convert_domain_url_regex_to_wildcard(val)
            if wc:
                ad_expected.append(f"DOMAIN-WILDCARD,{wc}")
        elif rtype in ("AND", "OR", "NOT") and "PROTOCOL," not in val.upper():
            ad_expected.append(f"{rtype},{val}")
        elif rtype == "PROCESS-NAME" and val not in w_procs:
            ad_expected.append(f"PROCESS-NAME,{val}")
        elif rtype in ("IP-CIDR", "IP-CIDR6"):
            net = ipaddress.ip_network(val.strip(), strict=False)
            ad_expected.append(f"{'IP-CIDR' if net.version == 4 else 'IP-CIDR6'},{net},no-resolve")
    ad_expected_sorted = sync_and_build.sort_rule_lines(ad_expected)
    yaml_lines = [l.strip()[2:].strip() for l in (RULES_DIR / "adblock.yaml").read_text(encoding="utf-8").splitlines() if l.strip().startswith("- ")]
    if yaml_lines != ad_expected_sorted:
        fail(f"rules/adblock.yaml mismatch: yaml={len(yaml_lines)} vs expected={len(ad_expected_sorted)}", errors)
    else:
        ok(f"rules/adblock.yaml synced with adblock.list ({len(yaml_lines)} rules)")

    if errors:
        print(f"\nVERIFICATION FAILED with {len(errors)} error(s).")
        return 1
    print("\nALL VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
