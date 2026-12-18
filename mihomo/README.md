# mihomo provider lists

Regenerated daily by `.github/workflows/daily-sync.yml` in this fork of
[liuzq2002/shiyi](https://github.com/liuzq2002/shiyi), which first merges
upstream. Formula: **(GOODBYEADS + shiyi-block) − shiyi-allow** (full set,
no intersection; per the shiyi README priority convention, allow wins
where block and allow overlap, $denyallow holes stay blocked).

- `fuckad.txt` — `+.domain` lines for a `behavior: domain`, `format: text`
  provider. `+.` matches the domain and all its subdomains. Parent domains
  whose subtree contains allow entries are kept, relying on the allow
  provider to exempt those children.
- `fuckad-allow.txt` — shiyi-allow as classical lines for a DIRECT provider,
  ordered first so allow wins overlaps.
- `fuckad-wildcard.txt` — everything a domain provider cannot express, as
  `behavior: classical`, `format: text` lines: `DOMAIN-WILDCARD,pattern`
  for wildcard patterns (plus a `*.pattern` twin restoring AdGuard `||`
  subdomain-boundary semantics; needs a mihomo core with DOMAIN-WILDCARD
  support, 2025-06 or later), `IP-CIDR,...,no-resolve` for IP/CIDR rules,
  and `DOMAIN-SUFFIX`/`DOMAIN` for underscore or single-label hostnames.
  Path/URL rules from the sources cannot be expressed in mihomo without
  over-blocking the whole host and are dropped.

Rule order matters: allow DIRECT first (allow wins overlaps, including
against shiyi-block wildcards in the classical list), then classical
REJECT, then the main REJECT list.

```yaml
rule-providers:
  fuckad:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/AntiOblivionis/shiyi/main/mihomo/fuckad.txt"
    path: ./rules/fuckad.txt
    interval: 86400
  fuckad-allow:
    type: http
    behavior: classical
    format: text
    url: "https://raw.githubusercontent.com/AntiOblivionis/shiyi/main/mihomo/fuckad-allow.txt"
    path: ./rules/fuckad-allow.txt
    interval: 86400
  fuckad-wildcard:
    type: http
    behavior: classical
    format: text
    url: "https://raw.githubusercontent.com/AntiOblivionis/shiyi/main/mihomo/fuckad-wildcard.txt"
    path: ./rules/fuckad-wildcard.txt
    interval: 86400
rules:
  - RULE-SET,fuckad-allow,DIRECT
  - RULE-SET,fuckad-wildcard,REJECT
  - RULE-SET,fuckad,REJECT
```

Notes:

- Keep the three `RULE-SET` lines in this order, before any other `DIRECT`
  rules that could match first. Without the allow provider, allowed
  subdomains under restored parent domains (e.g. under `umeng.com`) will
  be blocked.
- REJECT only covers traffic routed through mihomo; apps using their own
  DoH can bypass it.
