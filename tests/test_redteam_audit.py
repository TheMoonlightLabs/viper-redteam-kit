import unittest
from unittest.mock import patch
from redteam_audit import check_security_headers, check_x402_forged_headers, check_ssrf_bypasses


class TestRedteamAudit(unittest.TestCase):
    def test_missing_headers_flagged(self):
        findings = check_security_headers({})
        ids = {f["id"] for f in findings}
        self.assertIn("HDR-X-CONTENT-TYPE-OPTIONS", ids)
        self.assertIn("HDR-CONTENT-SECURITY-POLICY", ids)
        self.assertIn("HDR-STRICT-TRANSPORT-SECURITY", ids)

    def test_strong_headers_pass(self):
        hdrs = {
            "x-content-type-options": "nosniff",
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=63072000; includeSubDomains",
        }
        self.assertEqual(check_security_headers(hdrs), [])

    @patch("redteam_audit.http_req", return_value=(402, {}, '{"error":"payment_required"}'))
    def test_x402_strict_402_passes(self, _mock_req):
        self.assertEqual(check_x402_forged_headers("https://example.workers.dev/api/batch"), [])

    @patch("redteam_audit.http_req", return_value=(200, {}, '{"ok":true,"tier":"x402_paid"}'))
    def test_x402_bypass_flagged_critical(self, _mock_req):
        findings = check_x402_forged_headers("https://example.workers.dev/api/batch")
        self.assertEqual(len(findings), 4)
        self.assertTrue(all(f["severity"] == "CRITICAL" for f in findings))

    @patch("redteam_audit.http_req", return_value=(400, {}, '{"error":"blocked"}'))
    def test_ssrf_blocked_passes(self, _mock_req):
        self.assertEqual(check_ssrf_bypasses("https://example.workers.dev/api/audit"), [])

    @patch("redteam_audit.http_req", return_value=(200, {}, '{"ok":true}'))
    def test_ssrf_bypass_flagged_high(self, _mock_req):
        findings = check_ssrf_bypasses("https://example.workers.dev/api/audit")
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f["severity"] == "HIGH" for f in findings))


if __name__ == "__main__":
    unittest.main()
