#!/usr/bin/env python3
"""Maintain the mihomo rule-provider lists for this fork of liuzq2002/shiyi.

Formula: 主 − 白 + 黑, where 主 = GOODBYEADS dns.txt (fetched), 白 =
shiyi-allow.txt and 黑 = shiyi-block.txt (read from this repository, which
the workflow first merges with upstream liuzq2002/shiyi). The allow list is
subtracted from GOODBYEADS only; shiyi block entries are added afterwards
and therefore win where block and allow overlap.

Outputs:
- mihomo/fuckad.txt: full set as `+.domain` lines (behavior: domain).
  Parent domains whose subtree contains allow entries are kept; the allow
  provider below exempts those children, so it must be ordered first.
- mihomo/fuckad-allow.txt: shiyi-allow as classical lines for a DIRECT
  provider ordered before the REJECT providers. Allow entries covered by
  shiyi-block are omitted, preserving 黑 > 白 priority.
- mihomo/fuckad-wildcard.txt: everything a domain provider cannot express,
  as classical lines: `DOMAIN-WILDCARD,pattern` for wildcard patterns
  (plus a `*.pattern` twin restoring AdGuard `||` subdomain-boundary
  semantics), `IP-CIDR,...,no-resolve` for IP/CIDR rules, and
  `DOMAIN-SUFFIX`/`DOMAIN` for underscore or single-label hostnames.
  Path/URL rules (e.g. `||amazon.com/...^`) cannot be expressed in mihomo
  without over-blocking the whole host and are dropped.

Cloudflare DNS sync stays in the private personal_fuckad repository; this
fork only syncs upstream and maintains these lists.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import json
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
USER_AGENT = "shiyi-fork-mihomo-sync/1.0 (+github-actions)"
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


def parse_sources(goodbye: str, shiyi_block: str, shiyi_allow: str):
    black = [x for x in (parse_rule(line) for line in goodbye.splitlines()) if x]
    shiyi_block_lines = non_comment_lines(shiyi_block)
    shiyi_allow_lines = non_comment_lines(shiyi_allow)
    author_black = [x for x in (parse_rule(line) for line in shiyi_block_lines) if x]
    author_allow = [x for x in (parse_rule(line, allow=True) for line in shiyi_allow_lines) if x]

    if len(black) < 10_000 or len(author_black) < 300 or len(author_allow) < 25:
        raise ValueError(
            "Unexpectedly few source rules "
            f"(goodbye={len(black)}, shiyi_block={len(author_black)}, "
            f"shiyi_allow={len(author_allow)}): refusing to create an incomplete list"
        )
    return {
        "black": black,
        "author_black": author_black,
        "author_allow": author_allow,
        "shiyi_block_lines": shiyi_block_lines,
        "shiyi_allow_lines": shiyi_allow_lines,
    }


def prune_nested(domains) -> list[str]:
    kept = set(domains)
    return sorted(c for c in kept if not any(p in kept for p in list(ancestors(c))[1:]))


def mihomo_domains(src) -> tuple[list[str], dict]:
    """Full 主 − 白 + 黑 set for a mihomo domain rule-provider.

    A GOODBYEADS entry that is itself allow-matched is dropped. A strict
    parent of an allow entry is kept, relying on the allow DIRECT provider
    (ordered first) to exempt the allowed children. Shiyi block entries are
    added after the subtraction and are kept even where they overlap the
    allow list. Wildcard rules go to the classical list.
    """
    black, author_black, author_allow = src["black"], src["author_black"], src["author_allow"]
    allow_matcher = RuleMatcher(author_allow)
    goodbye_domains = {r.domain for r in black if not r.wildcard}
    block_domains = {r.domain for r in author_black if not r.wildcard}
    excluded = sorted(d for d in goodbye_domains if allow_matcher.can_match_descendant(d))
    dropped_parents = [d for d in excluded if not allow_matcher.matches(d)]
    full = (goodbye_domains - (set(excluded) - set(dropped_parents))) | block_domains
    result = prune_nested(full)
    report = {
        "mihomo_entries": len(result),
        "mihomo_goodbye_excluded_by_allow": len(excluded),
        "mihomo_restored_parent_domains": dropped_parents,
        "mihomo_goodbye_rules": len(black),
        "mihomo_shiyi_block_rules": len(author_black),
        "formula": "GOODBYEADS - shiyi allow + shiyi block (full, no intersection)",
    }
    return result, report


def wildcard_patterns(src, main_domains: list[str]) -> tuple[list[str], dict]:
    """Wildcard patterns for a classical provider (DOMAIN-WILDCARD lines).

    GOODBYEADS wildcard patterns that match an allow-listed domain are
    dropped (主 − 白); shiyi block patterns are kept as-is (+ 黑). Simple
    `*.domain` patterns already covered by a `+.domain` entry in the main
    list are redundant and dropped.
    """
    black, author_black, author_allow = src["black"], src["author_black"], src["author_allow"]
    allow_domains = [r.domain for r in author_allow if not r.wildcard]
    main_set = set(main_domains)

    def glob_match(pattern: str, host: str) -> bool:
        expr = re.escape(pattern).replace(r"\*", ".*")
        return re.fullmatch(expr, host, flags=re.I) is not None

    kept, dropped_allow, dropped_redundant = set(), [], []
    for r in black:
        if not r.wildcard:
            continue
        if any(glob_match(r.domain, d) for d in allow_domains):
            dropped_allow.append(r.domain)
        else:
            kept.add(r.domain)
    for r in author_black:
        if r.wildcard:
            kept.add(r.domain)
    for pattern in sorted(kept):
        if pattern.startswith("*.") and "*" not in pattern[2:]:
            suffix = pattern[2:]
            if any(part in main_set for part in ancestors(suffix)):
                dropped_redundant.append(pattern)
                kept.discard(pattern)
    result = sorted(kept)
    report = {
        "wildcard_entries": len(result),
        "wildcard_dropped_by_allow": sorted(set(dropped_allow)),
        "wildcard_dropped_redundant": dropped_redundant,
    }
    return result, report


def allow_lines(src) -> tuple[list[str], dict]:
    """shiyi-allow as classical lines for a DIRECT provider ordered first.

    Allow entries covered by shiyi-block (equal to or under a block domain,
    or matching a block wildcard) are omitted so 黑 keeps priority over 白,
    per the 主 − 白 + 黑 formula. Denyallow rules become exact DOMAIN lines
    only, since classical rules cannot express "suffix except hole"; their
    other subdomains stay blocked by the main list.
    """
    author_black, author_allow = src["author_black"], src["author_allow"]
    block_exact = {r.domain for r in author_black if not r.wildcard}
    block_wild = [r.domain for r in author_black if r.wildcard]

    def glob_match(pattern: str, host: str) -> bool:
        expr = re.escape(pattern).replace(r"\*", ".*")
        return re.fullmatch(expr, host, flags=re.I) is not None

    def covered_by_block(domain: str) -> bool:
        if any(part in block_exact for part in ancestors(domain)):
            return True
        return any(glob_match(p, domain) for p in block_wild)

    lines, omitted = [], []
    for r in sorted(author_allow, key=lambda r: r.domain):
        if r.wildcard:
            lines.append(f"DOMAIN-WILDCARD,{r.domain}")
            if not r.domain.startswith("*"):
                lines.append(f"DOMAIN-WILDCARD,*.{r.domain}")
        elif covered_by_block(r.domain):
            omitted.append(r.domain)
        elif r.denyallow:
            lines.append(f"DOMAIN,{r.domain}")
        else:
            lines.append(f"DOMAIN-SUFFIX,{r.domain}")
    report = {"allow_entries": len(lines), "allow_omitted_block_wins": sorted(omitted)}
    return lines, report


def classical_extras(goodbye: str, shiyi_block: str) -> tuple[list[str], dict]:
    """IP/CIDR and underscore/single-label rules from 主 and 黑.

    These do not parse as domain rules. IP rules become IP-CIDR with
    no-resolve so mihomo does not resolve every unmatched domain just to
    check them; they then only catch literal-IP destinations.
    """
    lines_out, ips, hosts = [], set(), set()
    for text in (goodbye, shiyi_block):
        for line in non_comment_lines(text):
            if parse_rule(line) is not None:
                continue
            s = line.strip().removeprefix("||").split("$")[0].rstrip("^").lower()
            try:
                ips.add(f"{ipaddress.ip_address(s)}/32")
                continue
            except ValueError:
                pass
            try:
                ips.add(str(ipaddress.ip_network(s, strict=False)))
                continue
            except ValueError:
                pass
            m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+):\d+", s)
            if m:
                try:
                    ips.add(f"{ipaddress.ip_address(m.group(1))}/32")
                    continue
                except ValueError:
                    pass
            if re.fullmatch(r"[a-z0-9._-]+", s) and ("_" in s or "." not in s):
                hosts.add(s)
    for ip in sorted(ips):
        lines_out.append(f"IP-CIDR,{ip},no-resolve")
    for host in sorted(hosts):
        kind = "DOMAIN-SUFFIX" if "." in host else "DOMAIN"
        lines_out.append(f"{kind},{host}")
    report = {"classical_ip_entries": len(ips), "classical_host_entries": sorted(hosts)}
    return lines_out, report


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
    """GOODBYEADS is fetched; shiyi rules come from this repo.

    The workflow merges upstream liuzq2002/shiyi before running this script,
    so the local files are the synced upstream copies.
    """
    goodbye_bytes = get_bytes(GOODBYEADS_URL, 16_000_000)
    shiyi_block_bytes = Path(shiyi_block_path).read_bytes()
    shiyi_allow_bytes = Path(shiyi_allow_path).read_bytes()
    return (
        goodbye_bytes.decode("utf-8-sig"),
        shiyi_block_bytes.decode("utf-8-sig"),
        shiyi_allow_bytes.decode("utf-8-sig"),
        {
            "goodbye_url": GOODBYEADS_URL,
            "goodbye_sha256": sha256(goodbye_bytes).hexdigest(),
            "shiyi_block_file": shiyi_block_path,
            "shiyi_block_sha256": sha256(shiyi_block_bytes).hexdigest(),
            "shiyi_allow_file": shiyi_allow_path,
            "shiyi_allow_sha256": sha256(shiyi_allow_bytes).hexdigest(),
        },
    )


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", default="out")
    p.add_argument("--shiyi-block", default="shiyi-block.txt")
    p.add_argument("--shiyi-allow", default="shiyi-allow.txt")
    p.add_argument("--mihomo-output", default="mihomo/fuckad.txt")
    p.add_argument("--wildcard-output", default="mihomo/fuckad-wildcard.txt")
    p.add_argument("--allow-output", default="mihomo/fuckad-allow.txt")
    p.add_argument("--min-mihomo-entries", type=int, default=50_000)
    args = p.parse_args(argv)
    goodbye, shiyi_block, shiyi_allow, source_report = fetch_sources(
        args.shiyi_block, args.shiyi_allow
    )
    src = parse_sources(goodbye, shiyi_block, shiyi_allow)
    mihomo, report = mihomo_domains(src)
    if len(mihomo) < args.min_mihomo_entries:
        raise ValueError(
            f"Unexpected mihomo list size {len(mihomo)}, minimum {args.min_mihomo_entries}, not writing"
        )
    wildcards, wildcard_report = wildcard_patterns(src, mihomo)
    report.update(wildcard_report)
    extras, extras_report = classical_extras(goodbye, shiyi_block)
    report.update(extras_report)
    allow_out, allow_report = allow_lines(src)
    report.update(allow_report)
    report.update(source_report)
    report["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    mihomo_path = Path(args.mihomo_output)
    mihomo_path.parent.mkdir(parents=True, exist_ok=True)
    mihomo_path.write_text("".join(f"+.{d}\n" for d in mihomo), encoding="utf-8")
    wildcard_path = Path(args.wildcard_output)
    wildcard_path.parent.mkdir(parents=True, exist_ok=True)
    classical_lines = []
    for w in wildcards:
        classical_lines.append(f"DOMAIN-WILDCARD,{w}")
        if not w.startswith("*"):
            # AdGuard || also matches at a subdomain boundary; mihomo glob
            # matches the whole hostname, so add the *. twin.
            classical_lines.append(f"DOMAIN-WILDCARD,*.{w}")
    classical_lines.extend(extras)
    wildcard_path.write_text(
        "".join(f"{line}\n" for line in classical_lines), encoding="utf-8"
    )
    allow_path = Path(args.allow_output)
    allow_path.parent.mkdir(parents=True, exist_ok=True)
    allow_path.write_text("".join(f"{line}\n" for line in allow_out), encoding="utf-8")
    print(json.dumps({
        "mihomo_entries": len(mihomo),
        "allow_entries": len(allow_out),
        "wildcard_entries": len(wildcards),
        "classical_lines": len(classical_lines),
        "restored_parent_domains": report["mihomo_restored_parent_domains"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
