# mihomo provider list

`fuckad.txt` is regenerated daily by `.github/workflows/daily-sync.yml` in
this fork of [liuzq2002/shiyi](https://github.com/liuzq2002/shiyi).

Formula: **GOODBYEADS − shiyi-allow + shiyi-block** (full set, no
intersection). Each line is `+.domain`, matching the domain and all its
subdomains, for a mihomo `behavior: domain`, `format: text` rule-provider:

```yaml
rule-providers:
  fuckad:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/AntiOblivionis/shiyi/main/mihomo/fuckad.txt"
    path: ./rules/fuckad.txt
    interval: 86400
rules:
  - RULE-SET,fuckad,REJECT
```

Notes:

- Put the `RULE-SET` line before any `DIRECT` rules that could match first.
- REJECT only covers traffic routed through mihomo; apps using their own
  DoH can bypass it.
- Wildcard rules from the sources cannot be expressed in a domain provider
  and are skipped (counted in the workflow's report artifact).
- A GOODBYEADS parent domain whose subtree contains a shiyi-allow entry is
  dropped whole, since one domain list cannot express "parent except allowed
  child"; specific subdomain entries under it usually remain.
