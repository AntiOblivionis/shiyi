# mihomo provider lists

Regenerated daily by `.github/workflows/daily-sync.yml` in this fork of
[liuzq2002/shiyi](https://github.com/liuzq2002/shiyi), which first merges
upstream. Formula: **GOODBYEADS − shiyi-allow + shiyi-block** (full set, no
intersection; block wins where block and allow overlap).

- `fuckad.txt` — `+.domain` lines for a `behavior: domain`, `format: text`
  provider. `+.` matches the domain and all its subdomains.
- `fuckad-wildcard.txt` — everything a domain provider cannot express, as
  `behavior: classical`, `format: text` lines: `DOMAIN-WILDCARD,pattern`
  for wildcard patterns (plus a `*.pattern` twin restoring AdGuard `||`
  subdomain-boundary semantics; needs a mihomo core with DOMAIN-WILDCARD
  support, 2025-06 or later), `IP-CIDR,...,no-resolve` for IP/CIDR rules,
  and `DOMAIN-SUFFIX`/`DOMAIN` for underscore or single-label hostnames.
  Path/URL rules from the sources cannot be expressed in mihomo without
  over-blocking the whole host and are dropped.

```yaml
rule-providers:
  fuckad:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/AntiOblivionis/shiyi/main/mihomo/fuckad.txt"
    path: ./rules/fuckad.txt
    interval: 86400
  fuckad-wildcard:
    type: http
    behavior: classical
    format: text
    url: "https://raw.githubusercontent.com/AntiOblivionis/shiyi/main/mihomo/fuckad-wildcard.txt"
    path: ./rules/fuckad-wildcard.txt
    interval: 86400
rules:
  - RULE-SET,fuckad,REJECT
  - RULE-SET,fuckad-wildcard,REJECT
```

Notes:

- Put the `RULE-SET` lines before any `DIRECT` rules that could match first.
- REJECT only covers traffic routed through mihomo; apps using their own
  DoH can bypass it.
- A GOODBYEADS parent domain whose subtree contains a shiyi-allow entry is
  dropped whole, since one domain list cannot express "parent except allowed
  child"; specific subdomain entries under it usually remain. The dropped
  parents are listed in the workflow's report artifact.
