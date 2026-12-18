import unittest

from sync import (
    DomainRule,
    RuleMatcher,
    mihomo_domains,
    parse_rule,
    parse_sources,
    allow_lines,
    classical_extras,
    wildcard_patterns,
)


def base_rules():
    goodbye = "\n".join(f"||irrelevant{i}.example.com^" for i in range(10001))
    shiyi_block = "\n".join(f"||private{i}.dev^$important" for i in range(301))
    shiyi_allow = "\n".join(f"@@||allow{i}.example.com^$important" for i in range(26))
    return goodbye, shiyi_block, shiyi_allow


class TestRules(unittest.TestCase):
    def test_parent_scope(self):
        m = RuleMatcher([DomainRule("example.com")])
        self.assertTrue(m.matches("ads.example.com"))
        self.assertFalse(m.matches("notexample.com"))

    def test_author_wild_allow(self):
        m = RuleMatcher([parse_rule("@@||*push.*^$important", allow=True)])
        self.assertTrue(m.matches("kwpush.kuwo.cn"))
        self.assertFalse(m.matches("ads.example.com"))

    def test_direct_whitelist(self):
        m = RuleMatcher([parse_rule("@@||a0.app.xiaomi.com^$important", allow=True)])
        self.assertTrue(m.matches("a0.app.xiaomi.com"))
        self.assertTrue(m.can_match_descendant("app.xiaomi.com"))

    def test_denyallow_exemption(self):
        rule = parse_rule("@@||m.sm.cn^$important,denyallow=dns.m.sm.cn|ad.m.sm.cn", allow=True)
        self.assertEqual(rule, DomainRule("m.sm.cn", False, ("dns.m.sm.cn", "ad.m.sm.cn")))
        m = RuleMatcher([rule])
        self.assertTrue(m.matches("m.sm.cn"))
        self.assertTrue(m.matches("api.m.sm.cn"))
        self.assertFalse(m.matches("dns.m.sm.cn"))
        self.assertFalse(m.matches("sub.dns.m.sm.cn"))
        self.assertTrue(m.can_match_descendant("sm.cn"))
        self.assertTrue(m.can_match_descendant("m.sm.cn"))
        self.assertFalse(m.can_match_descendant("dns.m.sm.cn"))
        self.assertFalse(m.can_match_descendant("sub.dns.m.sm.cn"))

    def test_denyallow_still_respects_other_allow_rules(self):
        m = RuleMatcher([
            parse_rule("@@||m.sm.cn^$important,denyallow=dns.m.sm.cn", allow=True),
            parse_rule("@@||dns.m.sm.cn^$important", allow=True),
        ])
        self.assertTrue(m.can_match_descendant("dns.m.sm.cn"))

    def test_mihomo_full_set(self):
        goodbye, shiyi_block, shiyi_allow = base_rules()
        goodbye += "\n||ads.example.net^\n||umeng.example.com^\n||aaid.umeng.example.com^"
        shiyi_block += "\n||extra.example.org^$important"
        shiyi_allow += "\n@@||ads.example.net^$important\n@@||cnlogs.umeng.example.com^$important"
        entries, report = mihomo_domains(parse_sources(goodbye, shiyi_block, shiyi_allow))
        self.assertNotIn("ads.example.net", entries)  # 主 − 白
        self.assertIn("extra.example.org", entries)  # + 黑
        # Parent overlapping an allowed child is restored; the allow DIRECT
        # provider exempts the child, and the specific subdomain entry is
        # pruned under the parent.
        self.assertIn("umeng.example.com", entries)
        self.assertNotIn("aaid.umeng.example.com", entries)
        self.assertIn("umeng.example.com", report["mihomo_restored_parent_domains"])

    def test_wildcard_patterns(self):
        goodbye, shiyi_block, shiyi_allow = base_rules()
        goodbye += "\n||*-adnet.example.com^\n||*.covered.example.net^\n||covered.example.net^\n||*push.example.org^"
        shiyi_block += "\n||tnc*-aliec*.example.com^$important"
        shiyi_allow += "\n@@||xpush.example.org^$important"
        src = parse_sources(goodbye, shiyi_block, shiyi_allow)
        main, _ = mihomo_domains(src)
        patterns, report = wildcard_patterns(src, main)
        self.assertIn("*-adnet.example.com", patterns)
        self.assertIn("tnc*-aliec*.example.com", patterns)  # + 黑
        # Pattern overlapping an allow domain is kept; allow DIRECT is
        # ordered first and exempts the overlap.
        self.assertIn("*push.example.org", patterns)
        self.assertNotIn("*.covered.example.net", patterns)  # redundant vs +.covered
        self.assertIn("*.covered.example.net", report["wildcard_dropped_redundant"])


if __name__ == "__main__":
    unittest.main()


class TestClassicalExtras(unittest.TestCase):
    def test_ip_and_underscore_rules(self):
        goodbye = "||103.224.182.210^\n||117.254.84.212:3000^\n||dl_dir.qq.com^\n||amazon.com/path^\n||ads.example.com^"
        block = "||216.239.35.0/24^$important\n||recommend_list.baidu.com^$important\n||diyibanzhu^$important"
        lines, report = classical_extras(goodbye, block)
        self.assertIn("IP-CIDR,103.224.182.210/32", lines)
        self.assertIn("IP-CIDR,117.254.84.212/32", lines)
        self.assertIn("IP-CIDR,216.239.35.0/24", lines)
        self.assertIn("DOMAIN-SUFFIX,dl_dir.qq.com", lines)
        self.assertIn("DOMAIN-SUFFIX,recommend_list.baidu.com", lines)
        self.assertIn("DOMAIN,diyibanzhu", lines)
        self.assertFalse(any("amazon" in line for line in lines))  # path rule dropped


class TestAllowLines(unittest.TestCase):
    def test_allow_wins_and_denyallow(self):
        goodbye, shiyi_block, shiyi_allow = base_rules()
        shiyi_block += "\n||biliapi.example.net^$important\n||shouji.example.cn^$important\n||log.*^$important"
        shiyi_allow += (
            "\n@@||grpc.biliapi.example.net^$important"      # under block parent: omitted
            "\n@@||shouji.example.cn^$important"              # exact block overlap: omitted
            "\n@@||log.dailygn.example.com^$important"        # block wildcard covers: omitted
            "\n@@||cnlogs.umeng.example.com^$important"       # kept
            "\n@@||m.sm.example.cn^$important,denyallow=dns.m.sm.example.cn"  # suffix; hole via inline rule
            "\n@@||*push.*^$important"
            "\n@@||quark.*^$important"
        )
        lines, report = allow_lines(parse_sources(goodbye, shiyi_block, shiyi_allow))
        self.assertIn("DOMAIN-SUFFIX,cnlogs.umeng.example.com", lines)
        self.assertIn("DOMAIN-SUFFIX,m.sm.example.cn", lines)
        self.assertEqual(report["denyallow_holes"], ["dns.m.sm.example.cn"])
        self.assertIn("DOMAIN-WILDCARD,*push.*", lines)
        self.assertIn("DOMAIN-WILDCARD,quark.*", lines)
        self.assertIn("DOMAIN-WILDCARD,*.quark.*", lines)
        # Allow wins overlaps: entries covered by block are still included.
        self.assertIn("DOMAIN-SUFFIX,grpc.biliapi.example.net", lines)
        self.assertIn("DOMAIN-SUFFIX,shouji.example.cn", lines)
        self.assertIn("DOMAIN-SUFFIX,log.dailygn.example.com", lines)


class TestAuthorAghSources(unittest.TestCase):
    def test_goodbye_allow_urlhaus_and_url_allow(self):
        goodbye, shiyi_block, shiyi_allow = base_rules()
        goodbye += "\n||wl.example.com^\n||ads.example.net^"
        goodbye_allow = "\n".join(
            [f"@@||ga{i}.example.com^" for i in range(26)]
            + ["@@||wl.example.com^", "@@||x.example.com^$generichide",
               "@@#.banner$image,domain=y.example.com"]
        )
        urlhaus = "\n".join(
            [f"||uh{i}.example.com^" for i in range(501)] + ["||ads.example.net^"]
        )
        shiyi_allow += "\n@@|https://shouji.example.com^\n@@|http://shouji.example.com^"
        src = parse_sources(goodbye, shiyi_block, shiyi_allow, goodbye_allow, urlhaus)
        entries, _ = mihomo_domains(src)
        self.assertNotIn("wl.example.com", entries)       # GOODBYEADS allow wins
        self.assertIn("ads.example.net", entries)          # URLHaus block kept
        self.assertIn("uh0.example.com", entries)          # URLHaus added
        lines, _ = allow_lines(src)
        self.assertIn("DOMAIN-SUFFIX,wl.example.com", lines)
        self.assertIn("DOMAIN,shouji.example.com", lines)  # URL-anchored exact
        self.assertFalse(any("generichide" in l or "banner" in l for l in lines))
        # $important shiyi-block beats plain GOODBYEADS allow (AGH precedence).
        shiyi_block2 = shiyi_block + "\n||wl.example.com^$important"
        src2 = parse_sources(goodbye, shiyi_block2, shiyi_allow, goodbye_allow, urlhaus)
        lines2, _ = allow_lines(src2)
        self.assertNotIn("DOMAIN-SUFFIX,wl.example.com", lines2)
