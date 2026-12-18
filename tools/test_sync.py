import unittest
from unittest.mock import patch

from sync import (
    Cloudflare,
    DomainRule,
    LIST_NAME,
    RuleMatcher,
    intersection,
    mihomo_domains,
    parse_rule,
    parse_sources,
)


def base_rules():
    goodbye = "\n".join(f"||irrelevant{i}.example.com^" for i in range(10001))
    shiyi_block = "\n".join(f"||private{i}.dev^$important" for i in range(301))
    shiyi_allow = "\n".join(f"@@||allow{i}.example.com^$important" for i in range(26))
    autumn = "\n".join(f"||unused{i}.notused.test^" for i in range(501))
    return goodbye, shiyi_block, shiyi_allow, autumn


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

    def test_no_expansion_when_autumn_is_parent(self):
        # AWAvenue matches both: upstream block only blocks one host, so export that host.
        goodbye, shiyi_block, shiyi_allow, autumn = base_rules()
        goodbye += "\n||ads.service.example.net^"
        autumn += "\n||service.example.net^"
        entries, _ = intersection(parse_sources(goodbye, shiyi_block, shiyi_allow, autumn))
        self.assertIn("ads.service.example.net", entries)
        self.assertNotIn("service.example.net", entries)

    def test_shiyi_whitelist_subtracts_intersection(self):
        goodbye, shiyi_block, shiyi_allow, autumn = base_rules()
        goodbye += "\n||ad.example.net^"
        shiyi_allow += "\n@@||ad.example.net^$important"
        autumn += "\n||ad.example.net^"
        entries, report = intersection(parse_sources(goodbye, shiyi_block, shiyi_allow, autumn))
        self.assertNotIn("ad.example.net", entries)
        self.assertIn("ad.example.net", report["excluded_by_shiyi_allow"])

    def test_shiyi_denyallow_keeps_hole_blocked_in_intersection(self):
        # Formula is 主 − 白 + 黑: the shiyi block entry m.sm.cn is added after
        # the allow subtraction, so it wins over the allow rule for m.sm.cn.
        goodbye, shiyi_block, shiyi_allow, autumn = base_rules()
        shiyi_block += "\n||dns.m.sm.cn^$important\n||m.sm.cn^$important"
        shiyi_allow += "\n@@||m.sm.cn^$important,denyallow=dns.m.sm.cn"
        autumn += "\n||dns.m.sm.cn^\n||m.sm.cn^"
        entries, report = intersection(parse_sources(goodbye, shiyi_block, shiyi_allow, autumn))
        self.assertIn("m.sm.cn", entries)
        self.assertIn("m.sm.cn", report["kept_block_overrides_allow"])
        self.assertNotIn("m.sm.cn", report["excluded_by_shiyi_allow"])

    def test_block_parent_overrides_allow_child(self):
        goodbye, shiyi_block, shiyi_allow, autumn = base_rules()
        shiyi_block += "\n||shouji.example.cn^$important"
        shiyi_allow += "\n@@||api.shouji.example.cn^$important"
        autumn += "\n||shouji.example.cn^"
        entries, report = intersection(parse_sources(goodbye, shiyi_block, shiyi_allow, autumn))
        self.assertIn("shouji.example.cn", entries)
        self.assertIn("shouji.example.cn", report["kept_block_overrides_allow"])

    def test_mihomo_full_set(self):
        goodbye, shiyi_block, shiyi_allow, autumn = base_rules()
        goodbye += "\n||ads.example.net^\n||umeng.example.com^\n||aaid.umeng.example.com^"
        shiyi_block += "\n||extra.example.org^$important"
        shiyi_allow += "\n@@||ads.example.net^$important\n@@||cnlogs.umeng.example.com^$important"
        entries, report = mihomo_domains(parse_sources(goodbye, shiyi_block, shiyi_allow, autumn))
        self.assertNotIn("ads.example.net", entries)  # 主 − 白
        self.assertIn("extra.example.org", entries)  # + 黑
        # Parent overlapping an allowed child is dropped whole; the specific
        # subdomain entry under it remains.
        self.assertNotIn("umeng.example.com", entries)
        self.assertIn("aaid.umeng.example.com", entries)
        self.assertIn("umeng.example.com", report["mihomo_dropped_parent_domains"])


class TestCloudflareSync(unittest.TestCase):
    def test_fails_before_upload_on_large_shrink(self):
        cf = Cloudflare("a" * 32, "test-only")
        before = {f"old{i}.example.com" for i in range(900)}
        with (
            patch.object(cf, "find_unique", side_effect=[{"id": "fake-list", "name": LIST_NAME, "type": "DOMAIN"}]),
            patch.object(cf, "list_items", return_value=before),
            patch.object(cf, "req") as api,
        ):
            with self.assertRaisesRegex(RuntimeError, "shrink"):
                cf.sync([f"new{i}.example.com" for i in range(620)], 50, False)
            api.assert_not_called()

    def test_create_list_and_dns_policy(self):
        cf = Cloudflare("a" * 32, "fake-token")
        calls = []

        def fake_req(path, method="GET", data=None):
            calls.append((path, method, data))
            return {"id": "12121212-1212-1212-1212-121212121212"}

        with patch.object(cf, "find_unique", return_value=None), patch.object(cf, "req", side_effect=fake_req):
            cf.sync(["ads.example.org"], 50, False)
        self.assertEqual([c[1] for c in calls], ["POST", "POST"])
        self.assertEqual(calls[0][2]["items"], [{"value": "ads.example.org"}])
        self.assertEqual(calls[1][2]["traffic"], "any(dns.domains[*] in $12121212-1212-1212-1212-121212121212)")


if __name__ == "__main__":
    unittest.main()
