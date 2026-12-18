#!/usr/bin/env python3
"""Daily sync for this fork of liuzq2002/shiyi. Two outputs, one formula.

Let 主 = GOODBYEADS dns.txt, 白 = shiyi-allow.txt, 黑 = shiyi-block.txt
(the two shiyi files are read from this repository, which the workflow first
merges with upstream liuzq2002/shiyi). The combined block set is

    主 − 白 + 黑

i.e. the allow list is subtracted from GOODBYEADS only; shiyi block entries
are added afterwards and therefore win where block and allow overlap.

Outputs:
1. Cloudflare Gateway DNS list: (主 − 白 + 黑) ∩ AWAvenue full, the
   conservative intersection that fits the 1,000-entry DOMAIN list limit.
2. mihomo rule-provider list (mihomo/fuckad.txt): the full 主 − 白 + 黑 set
   as `+.domain` lines (behavior: domain, format: text), no intersection.

Only safe DNS-domain entries are exported; wildcard/IP/path rules that cannot
be represented are counted in the report and skipped, never guessed.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

GOODBYEADS_URL = (
    "https://raw.githubusercontent.com/8680/GOODBYEADS/"
    "master/data/rules/dns.txt"
)
AUTUMN_URL = (
    "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/"
    "main/Filters/AWAvenue-Ads-Rule-Adguard.txt"
)
BASE_API = "https://api.cloudflare.com/client/v4"
LIST_NAME = "Auto-AGH-AWAvenue-DNS-Intersection"
POLICY_NAME = "Auto DNS Block - AGH x AWAvenue"
USER_AGENT = "shiyi-fork-daily-sync/1.0 (+github-actions)"
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)


@dataclass(frozen=True)
class DomainRule:
    domain: str
    wildcard: bool = False
    denyallow: tuple[str, ...] = ()

    def is_denied(self, host: str) -> bool:
        if not self.denyallow:
            return False
        return any(part in self.denyallow for part in ancestors(host))

    def matches(self, host: str) -> bool:
        if self.is_denied(host):
            return False
        for part in ancestors(host):
            if self.wildcard:
                expr = re.escape(self.domain).replace(r"\*", ".*")
                if re.fullmatch(expr, part, flags=re.I):
                    return True
            elif part == self.domain:
                return True
        return False


def ancestors(domain: str):
    parts = domain.lower().strip(".").split(".")
    for i in range(len(parts) - 1):
        yield ".".join(parts[i:])


def valid_host(host: str) -> bool:
    if len(host) > 253 or host.count(".") < 1 or "*" in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    return all(HOST_LABEL.fullmatch(t) for t in host.split("."))


def non_comment_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and line.strip()[0] not in "#!["
    ]


def parse_rule(line: str, allow: bool = False) -> DomainRule | None:
    """Conservatively accept domain-scoped Adblock rules, including `$important`.

    Complex rules/URL paths/regex and non-domain filters are not suitable for CF
    DOMAIN entries. For allow-only rules, `@@host^` and `$denyallow=...` are
    recognized too.
    """
    s = line.strip()
    if not s or s[0] in "#![":
        return None
    if s.startswith("@@"):
        s = s[2:]
    elif allow:
        return None
    if s.startswith("||"):
        s = s[2:]
    elif not allow:
        return None
    denyallow: tuple[str, ...] = ()
    if "$" in s:
        s, options = s.split("$", 1)
        if not allow:
            if options.strip() != "important":
                return None
        else:
            # Parse explicit `$denyallow=` exemptions (e.g. allow parent while
            # keeping a subdomain blocked) and ignore other qualifiers so we
            # never accidentally revoke access permitted by the author.
            parsed_deny: list[str] = []
            for opt in options.split(","):
                opt = opt.strip()
                if opt.lower().startswith("denyallow="):
                    for raw_domain in opt.split("=", 1)[1].split("|"):
                        candidate = raw_domain.strip().lower().rstrip(".")
                        if valid_host(candidate):
                            parsed_deny.append(candidate)
            if parsed_deny:
                denyallow = tuple(dict.fromkeys(parsed_deny))
    if s.endswith("^"):
        s = s[:-1]
    if "/" in s or ":" in s or "?" in s or "|" in s:
        return None
    s = s.lower().rstrip(".")
    if not s or s.startswith(".") or s.endswith("."):
        return None
    if "*" in s:
        if not re.fullmatch(r"[a-z0-9.*_-]+", s) or s.count(".") < 1:
            return None
        return DomainRule(s, True, denyallow)
    if not valid_host(s):
        return None
    return DomainRule(s, False, denyallow)


class RuleMatcher:
    def __init__(self, rules: list[DomainRule]):
        self.exact = {r.domain for r in rules if not r.wildcard and not r.denyallow}
        self.exact_with_deny = [r for r in rules if not r.wildcard and r.denyallow]
        self.wild = [r for r in rules if r.wildcard]

    def matches(self, host: str) -> bool:
        if any(part in self.exact for part in ancestors(host)):
            return True
        if any(r.matches(host) for r in self.exact_with_deny):
            return True
        return any(r.matches(host) for r in self.wild)

    def can_match_descendant(self, domain: str) -> bool:
        """Forbid exporting a broad block that shadows a narrower allow.

        Wildcard author allows are checked against candidate itself and common
        representable patterns. If overlap is uncertain, conservatively skip.
        For allow rules with `$denyallow`, domains inside `denyallow` (and
        their descendants) are explicitly excluded from that allow rule.
        """
        if any(w == domain or w.endswith("." + domain) for w in self.exact):
            return True
        if any(part in self.exact for part in ancestors(domain)):
            return True
        for rule in self.exact_with_deny:
            if rule.is_denied(domain):
                continue
            if rule.domain == domain or rule.domain.endswith("." + domain) or rule.matches(domain):
                return True
        for rule in self.wild:
            if rule.is_denied(domain):
                continue
            if rule.matches(domain):
                return True
            glob = rule.domain
            if glob.startswith("*") and (glob[1:].lstrip(".").endswith(domain) or domain in glob):
                return True
        return False


def parse_sources(goodbye: str, shiyi_block: str, shiyi_allow: str, autumn: str):
    black = [x for x in (parse_rule(line) for line in goodbye.splitlines()) if x]
    shiyi_block_lines = non_comment_lines(shiyi_block)
    shiyi_allow_lines = non_comment_lines(shiyi_allow)
    author_black = [x for x in (parse_rule(line) for line in shiyi_block_lines) if x]
    author_allow = [x for x in (parse_rule(line, allow=True) for line in shiyi_allow_lines) if x]
    autumn_lines = non_comment_lines(autumn)
    autumn_rules = [x for x in (parse_rule(line) for line in autumn_lines) if x]

    if len(black) < 10_000 or len(author_black) < 300 or len(author_allow) < 25 or len(autumn_rules) < 500:
        raise ValueError(
            "Unexpectedly few source rules "
            f"(goodbye={len(black)}, shiyi_block={len(author_black)}, "
            f"shiyi_allow={len(author_allow)}, autumn={len(autumn_rules)}): "
            "refusing to create an incomplete list"
        )
    if len(autumn_lines) - len(autumn_rules) > 12:
        raise ValueError("Too many unparsed AWAvenue rules; review upstream changes")
    return {
        "black": black,
        "author_black": author_black,
        "author_allow": author_allow,
        "autumn_rules": autumn_rules,
        "shiyi_block_lines": shiyi_block_lines,
        "shiyi_allow_lines": shiyi_allow_lines,
        "autumn_lines": autumn_lines,
    }


def prune_nested(domains) -> list[str]:
    kept = set(domains)
    return sorted(c for c in kept if not any(p in kept for p in list(ancestors(c))[1:]))


def intersection(src) -> tuple[list[str], dict]:
    """(主 − 白 + 黑) ∩ 秋风, evaluated per candidate domain.

    A candidate is dropped when the allow list overlaps its subtree, unless a
    shiyi block rule at the candidate or an ancestor covers the whole subtree:
    黑 is added after 白 is subtracted, so block wins that overlap.
    """
    black, author_black = src["black"], src["author_black"]
    author_allow, autumn_rules = src["author_allow"], src["autumn_rules"]
    combined_blocks = black + author_black
    b_matcher = RuleMatcher(combined_blocks)
    a_matcher = RuleMatcher(autumn_rules)
    allow_matcher = RuleMatcher(author_allow)
    block_exact = {r.domain for r in author_black if not r.wildcard}

    # Two directions: when either source has a more specific DNS suffix, it is
    # that narrower domain, not its broader ancestor, that can be exported.
    candidates = set()
    for r in autumn_rules:
        if not r.wildcard and b_matcher.matches(r.domain):
            candidates.add(r.domain)
    for r in combined_blocks:
        if not r.wildcard and a_matcher.matches(r.domain):
            candidates.add(r.domain)

    def block_covers(candidate: str) -> bool:
        return any(part in block_exact for part in ancestors(candidate))

    excluded = sorted(
        c for c in candidates
        if allow_matcher.can_match_descendant(c) and not block_covers(c)
    )
    kept_despite_allow = sorted(
        c for c in candidates
        if allow_matcher.can_match_descendant(c) and block_covers(c)
    )
    result = prune_nested(candidates.difference(excluded))
    report = {
        "goodbye_domain_rules": len(black),
        "shiyi_block_domain_rules": len(author_black),
        "shiyi_block_unsupported_rules": [s for s in src["shiyi_block_lines"] if parse_rule(s) is None],
        "shiyi_allow_domain_rules": len(author_allow),
        "shiyi_allow_unsupported_rules": [s for s in src["shiyi_allow_lines"] if parse_rule(s, allow=True) is None],
        "autumn_dns_domain_rules": len(autumn_rules),
        "autumn_unsupported_rules": [s for s in src["autumn_lines"] if parse_rule(s) is None],
        "intersection_before_allow": len(candidates),
        "excluded_by_shiyi_allow": excluded,
        "kept_block_overrides_allow": kept_despite_allow,
        "final_entries": len(result),
        "formula": "(GOODBYEADS - shiyi allow + shiyi block) INTERSECT AWAvenue full",
        "note": "GOODBYEADS allow.txt is NOT subtracted, per requested formula; wildcard/IP/path-only rules cannot be fully represented as CF domain entries.",
    }
    return result, report


def mihomo_domains(src) -> tuple[list[str], dict]:
    """Full 主 − 白 + 黑 set for a mihomo domain rule-provider.

    A single domain-behavior list cannot express "parent except allowed
    child", so a GOODBYEADS entry whose subtree overlaps the allow list is
    dropped whole (specific subdomain entries under it usually remain).
    Shiyi block entries are added after the subtraction and are kept even
    where they overlap the allow list. Wildcard rules are skipped.
    """
    black, author_black, author_allow = src["black"], src["author_black"], src["author_allow"]
    allow_matcher = RuleMatcher(author_allow)
    goodbye_domains = {r.domain for r in black if not r.wildcard}
    block_domains = {r.domain for r in author_black if not r.wildcard}
    excluded = sorted(d for d in goodbye_domains if allow_matcher.can_match_descendant(d))
    dropped_parents = [d for d in excluded if not allow_matcher.matches(d)]
    full = (goodbye_domains - set(excluded)) | block_domains
    result = prune_nested(full)
    report = {
        "mihomo_entries": len(result),
        "mihomo_goodbye_excluded_by_allow": len(excluded),
        "mihomo_dropped_parent_domains": dropped_parents,
        "mihomo_wildcard_rules_skipped": sum(r.wildcard for r in black + author_black),
        "formula": "GOODBYEADS - shiyi allow + shiyi block (full, no intersection)",
    }
    return result, report


def http_json(url: str, token: str | None = None, method: str = "GET", data=None):
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    payload = None
    if data is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(data, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=payload, method=method, headers=headers)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                value = json.load(resp)
            if url.startswith(BASE_API) and not value.get("success", False):
                raise RuntimeError(f"Cloudflare API rejected {method} {url}: {value.get('errors')}")
            return value
        except urllib.error.HTTPError as exc:
            if attempt < 2 and exc.code in (429, 500, 502, 503, 504):
                time.sleep(3 * (attempt + 1))
                continue
            detail = exc.read(4096).decode("utf-8", "replace")
            raise RuntimeError(f"HTTP {exc.code} on {method} {url}: {detail}") from exc
    raise AssertionError("unreachable")


def get_bytes(url: str, max_bytes: int = 16_000_000) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as f:
                data = f.read(max_bytes + 1)
            if not data or len(data) > max_bytes:
                raise ValueError("Downloaded empty or oversized file: " + url)
            return data
        except urllib.error.HTTPError as exc:
            if attempt < 2 and exc.code in (429, 500, 502, 503, 504):
                time.sleep(3 * (attempt + 1))
                continue
            detail = exc.read(4096).decode("utf-8", "replace")
            raise RuntimeError(f"HTTP {exc.code} on GET {url}: {detail}") from exc
        except urllib.error.URLError:
            if attempt < 2:
                time.sleep(3 * (attempt + 1))
                continue
            raise
    raise AssertionError("unreachable")


def fetch_sources(shiyi_block_path: str, shiyi_allow_path: str):
    """GOODBYEADS and AWAvenue are fetched; shiyi rules come from this repo.

    The workflow merges upstream liuzq2002/shiyi before running this script,
    so the local files are the synced upstream copies.
    """
    goodbye_bytes = get_bytes(GOODBYEADS_URL, 16_000_000)
    autumn_bytes = get_bytes(AUTUMN_URL, 2_000_000)
    shiyi_block_bytes = Path(shiyi_block_path).read_bytes()
    shiyi_allow_bytes = Path(shiyi_allow_path).read_bytes()
    return (
        goodbye_bytes.decode("utf-8-sig"),
        shiyi_block_bytes.decode("utf-8-sig"),
        shiyi_allow_bytes.decode("utf-8-sig"),
        autumn_bytes.decode("utf-8-sig"),
        {
            "goodbye_url": GOODBYEADS_URL,
            "goodbye_sha256": sha256(goodbye_bytes).hexdigest(),
            "shiyi_block_file": shiyi_block_path,
            "shiyi_block_sha256": sha256(shiyi_block_bytes).hexdigest(),
            "shiyi_allow_file": shiyi_allow_path,
            "shiyi_allow_sha256": sha256(shiyi_allow_bytes).hexdigest(),
            "autumn_url": AUTUMN_URL,
            "autumn_sha256": sha256(autumn_bytes).hexdigest(),
        },
    )


class Cloudflare:
    def __init__(self, account: str, token: str):
        if not re.fullmatch(r"[a-f0-9]{32}", account, re.I):
            raise ValueError("CF_ACCOUNT_ID must be 32 hex chars")
        self.base = f"{BASE_API}/accounts/{account}/gateway"
        self.token = token

    def req(self, path: str, method="GET", data=None):
        return http_json(self.base + path, self.token, method, data)["result"]

    def find_unique(self, path: str, name: str):
        resources = self.req(path)
        matches = [r for r in resources if r.get("name") == name]
        if len(matches) > 1:
            raise RuntimeError("Multiple Cloudflare resources have the same name: " + name)
        return matches[0] if matches else None

    def list_items(self, list_id: str) -> set[str]:
        result = set()
        page = 1
        while True:
            response = http_json(self.base + f"/lists/{list_id}/items?page={page}&per_page=1000", self.token)
            for item in response.get("result", []):
                result.add(item["value"].lower())
            info = response.get("result_info") or {}
            if page >= info.get("total_pages", 1):
                break
            page += 1
            if page > 100:
                raise RuntimeError("Gateway list pagination exceeded 100 pages")
        return result

    def sync(self, domains: list[str], precedence: int, allow_large_change: bool):
        wanted = set(domains)
        existing = self.find_unique("/lists", LIST_NAME)
        if existing and existing.get("type") != "DOMAIN":
            raise RuntimeError("Target list exists with non-DOMAIN type")
        if existing:
            list_id = existing["id"]
            before = self.list_items(list_id)
            if before == wanted:
                print(f"Cloudflare list unchanged ({len(wanted)} entries): {list_id}")
            else:
                if not allow_large_change and before and len(wanted) < len(before) * .75:
                    raise RuntimeError(f"List would shrink {len(before)} -> {len(wanted)} (>25%); refusal")
                print(f"Cloudflare list update: {len(before)} -> {len(wanted)}")
                self.req(f"/lists/{list_id}", "PUT", {
                    "name": LIST_NAME, "type": "DOMAIN",
                    "description": "Automated conservative AGH x AWAvenue DNS intersection",
                    "items": [{"value": x} for x in domains],
                })
        else:
            created = self.req("/lists", "POST", {
                "name": LIST_NAME, "type": "DOMAIN",
                "description": "Automated conservative AGH x AWAvenue DNS intersection",
                "items": [{"value": x} for x in domains],
            })
            list_id = created["id"]
            print("Created Gateway list:", list_id)

        # Never change/delete unrelated rules or policies. If an existing named
        # policy is managed by a human and differs, error out rather than overwrite.
        expression = f"any(dns.domains[*] in ${list_id})"
        rule = self.find_unique("/rules", POLICY_NAME)
        if rule:
            normalized_traffic = re.sub(r"\s+", "", rule.get("traffic") or "")
            normalized_expected = re.sub(r"\s+", "", expression)
            if (rule.get("action") != "block" or sorted(rule.get("filters", [])) != ["dns"]
                    or normalized_traffic != normalized_expected):
                raise RuntimeError("Named DNS policy differs from managed definition; refusing to overwrite")
            if not rule.get("enabled", False):
                raise RuntimeError("Managed policy has been disabled manually; not re-enabling it")
            print("Existing DNS block policy:", rule["id"])
        else:
            created = self.req("/rules", "POST", {
                "name": POLICY_NAME, "description": "Automatically blocks shared AGH x AWAvenue domains",
                "enabled": True, "action": "block", "filters": ["dns"],
                "precedence": precedence, "traffic": expression,
            })
            print("Created DNS block policy:", created["id"])
        return list_id


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--deploy", action="store_true", help="Upload verified intersection to Cloudflare")
    p.add_argument("--output", default="out")
    p.add_argument("--shiyi-block", default="shiyi-block.txt")
    p.add_argument("--shiyi-allow", default="shiyi-allow.txt")
    p.add_argument("--mihomo-output", default="mihomo/fuckad.txt")
    p.add_argument("--min-entries", type=int, default=600)
    p.add_argument("--max-entries", type=int, default=1000)
    p.add_argument("--min-mihomo-entries", type=int, default=50_000)
    p.add_argument("--precedence", type=int, default=50)
    p.add_argument("--allow-large-change", action="store_true")
    args = p.parse_args(argv)
    goodbye, shiyi_block, shiyi_allow, autumn, source_report = fetch_sources(
        args.shiyi_block, args.shiyi_allow
    )
    src = parse_sources(goodbye, shiyi_block, shiyi_allow, autumn)
    domains, report = intersection(src)
    mihomo, mihomo_report = mihomo_domains(src)
    if len(mihomo) < args.min_mihomo_entries:
        raise ValueError(
            f"Unexpected mihomo list size {len(mihomo)}, minimum {args.min_mihomo_entries}, not writing"
        )
    report.update(mihomo_report)
    report.update(source_report)
    report["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "intersection-domains.txt").write_text("\n".join(domains) + "\n", encoding="utf-8")
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    mihomo_path = Path(args.mihomo_output)
    mihomo_path.parent.mkdir(parents=True, exist_ok=True)
    mihomo_path.write_text("".join(f"+.{d}\n" for d in mihomo), encoding="utf-8")
    print(json.dumps({
        "source": source_report,
        "cf_entries": len(domains),
        "excluded_by_shiyi_allow": len(report["excluded_by_shiyi_allow"]),
        "kept_block_overrides_allow": report["kept_block_overrides_allow"],
        "mihomo_entries": len(mihomo),
        "unsupported_autumn_rules": len(report["autumn_unsupported_rules"]),
    }, ensure_ascii=False))
    if not (args.min_entries <= len(domains) <= args.max_entries):
        raise ValueError(f"Unexpected list size {len(domains)}, allowed [{args.min_entries}, {args.max_entries}], not deploying")
    if args.deploy:
        account, token = os.getenv("CF_ACCOUNT_ID", ""), os.getenv("CF_API_TOKEN", "")
        if not account or not token:
            raise RuntimeError("CF_ACCOUNT_ID and CF_API_TOKEN secrets are required for deployment")
        Cloudflare(account, token).sync(domains, args.precedence, args.allow_large_change)
    else:
        print("DRY RUN: Cloudflare was not modified")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
