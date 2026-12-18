# mihomo provider lists

Regenerated daily by `.github/workflows/daily-sync.yml` in this fork of
[liuzq2002/shiyi](https://github.com/liuzq2002/shiyi), which first merges
upstream. Sources mirror the author's AdGuard Home setup
([Adguard-Home-For-Magisk-Mod](https://github.com/liuzq2002/Adguard-Home-For-Magisk-Mod)):
block = GOODBYEADS dns.txt + URLHaus + shiyi-block, whitelist = GOODBYEADS
allow.txt (plain DNS rules) + shiyi-allow. Allow wins overlaps; $denyallow
holes stay blocked via the inline REJECT lines in the snippet below
(regenerated daily between the markers).

- `fuckad.txt` — `+.domain` lines for a `behavior: domain`, `format: text`
  provider. `+.` matches the domain and all its subdomains. Parent domains
  whose subtree contains allow entries are kept, relying on the allow
  provider to exempt those children.
- `fuckad-allow.txt` — whitelist as classical lines for a DIRECT provider,
  ordered first so allow wins overlaps.
- `fuckad-wildcard.txt` — everything a domain provider cannot express, as
  `behavior: classical`, `format: text` lines: `DOMAIN-WILDCARD,pattern`
  for wildcard patterns (plus a `*.pattern` twin restoring AdGuard `||`
  subdomain-boundary semantics; needs a mihomo core with DOMAIN-WILDCARD
  support, 2025-06 or later), `IP-CIDR` for IP/CIDR rules (no no-resolve:
  this list assumes fake-ip / full resolution like AGH, so domains
  resolving to a blocked IP are caught too),
  and `DOMAIN-SUFFIX`/`DOMAIN` for underscore or single-label hostnames.
  Path/URL rules from the sources cannot be expressed in mihomo without
  over-blocking the whole host and are dropped.

Rule order matters: denyallow-hole REJECT lines first, then allow DIRECT
(allow wins overlaps, including against shiyi-block wildcards in the
classical list), then classical REJECT, then the main REJECT list.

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
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    TLS:
      ports: [443, 8443]
    HTTP:
      ports: [80, 8080]
      override-destination: true
    QUIC:
      ports: [443, 8443]
rules:
# denyallow-holes:start
  - DOMAIN-SUFFIX,adn.tapapis.cn,REJECT
  - DOMAIN-SUFFIX,dns.m.sm.cn,REJECT
# denyallow-holes:end
  - RULE-SET,fuckad-allow,DIRECT
  - RULE-SET,fuckad-wildcard,REJECT
  - RULE-SET,fuckad,REJECT
```

Notes:

- Keep the hole lines and the three `RULE-SET` lines in this order, before
  any other `DIRECT`
  rules that could match first. Without the allow provider, allowed
  subdomains under restored parent domains (e.g. under `umeng.com`) will
  be blocked.
- REJECT only covers traffic routed through mihomo; apps using their own
  DoH can bypass it. The sniffer block mirrors the module's SNI filter
  ports (TLS/QUIC 443/8443, HTTP 80/8080) so connections that bypass DNS
  still match domain rules by SNI/Host. `override-destination: false`
  keeps fake-ip routing intact; the sniffed domain is still used for rule
  matching.
