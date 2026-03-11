import unittest

from phishing_engine import DEFAULT_HEURISTICS, PolicyRule, scan_email_text


class ScanEngineTests(unittest.TestCase):
    def test_phishing_sample_scores_as_critical(self):
        with open("email.txt", "r", encoding="utf-8") as handle:
            result = scan_email_text(handle.read(), filename="email.txt")

        self.assertEqual(result.verdict, "YES")
        self.assertEqual(result.score, 90)
        self.assertEqual(result.severity, "Critical")
        self.assertTrue(any(f.code == "SPOOFED_SENDER" for f in result.findings))
        self.assertTrue(any(ioc.type == "ip" for ioc in result.iocs))

    def test_allowlist_suppresses_domain_based_findings(self):
        text = "From: alerts@example.com\nSee https://portal.partner.click/login"
        result = scan_email_text(
            text,
            filename="allowed.txt",
            policy_rules=[PolicyRule(kind="allow", match_type="exact", value="portal.partner.click", rule_id=11)],
        )

        self.assertEqual(result.score, 0)
        suppressed = [finding for finding in result.findings if finding.suppressed]
        self.assertTrue(any(finding.code == "SUSPICIOUS_TLD" for finding in suppressed))
        self.assertTrue(any(finding.policy_rule_id == 11 for finding in suppressed))

    def test_blocklist_overrides_allowlist(self):
        text = "From: alerts@example.com\nSee https://paypa1.com/login"
        result = scan_email_text(
            text,
            filename="override.txt",
            policy_rules=[
                PolicyRule(kind="allow", match_type="suffix", value="paypa1.com", rule_id=1),
                PolicyRule(kind="block", match_type="exact", value="paypa1.com", rule_id=2),
            ],
        )

        self.assertEqual(result.verdict, "YES")
        self.assertTrue(any(finding.code == "BLOCKLIST_MATCH" for finding in result.findings))
        self.assertIn(2, {ioc.policy_rule_id for ioc in result.iocs if ioc.policy_state == "block"})

    def test_iocs_are_deduplicated(self):
        text = (
            "From: alerts@example.com\n"
            "Visit https://portal.example.com/login\n"
            "Visit https://portal.example.com/login\n"
        )
        result = scan_email_text(text, filename="dedupe.txt")

        urls = [ioc for ioc in result.iocs if ioc.type == "url"]
        domains = [ioc for ioc in result.iocs if ioc.type == "domain"]
        self.assertEqual(len(urls), 1)
        self.assertEqual(len(domains), 1)

    def test_custom_heuristics_change_score(self):
        text = "From: support@paypaI.com\nhttp://192.168.1.50/verify"
        result = scan_email_text(
            text,
            filename="weighted.txt",
            heuristic_weights={**DEFAULT_HEURISTICS, "IP_IN_URL": 10, "SPOOFED_SENDER": 10},
        )

        self.assertEqual(result.score, 25)
        self.assertEqual(result.severity, "Medium")


if __name__ == "__main__":
    unittest.main()
