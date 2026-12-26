import unittest
from redteam_audit import check_security_headers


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


if __name__ == "__main__":
    unittest.main()
