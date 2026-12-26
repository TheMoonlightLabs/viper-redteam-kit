#!/usr/bin/env python3
"""Zero-dependency defensive security & contract auditor for live HTTP APIs / Cloudflare Workers."""

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Tuple


def http_req(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: Dict[str, str] | None = None,
    timeout: float = 10.0,
) -> Tuple[int, Dict[str, str], str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in err.headers.items()}
        return err.code, hdrs, err.read().decode("utf-8", errors="replace")


def check_security_headers(headers: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    recommended = [
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", None),
        ("strict-transport-security", None),
    ]
    for name, expected in recommended:
        val = headers.get(name)
        if not val:
            findings.append(
                {
                    "id": f"HDR-{name.upper()}",
                    "severity": "LOW",
                    "detail": f"Missing recommended security header: {name}",
                }
            )
        elif expected and expected not in val.lower():
            findings.append(
                {
                    "id": f"HDR-{name.upper()}-WEAK",
                    "severity": "LOW",
                    "detail": f"Header {name}='{val}' does not include '{expected}'",
                }
            )
    return findings


def check_malformed_json(endpoint_url: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    status, _, body = http_req(
        endpoint_url,
        method="POST",
        body=b"{malformed_json",
        headers={"Content-Type": "application/json"},
    )
    if status >= 500:
        findings.append(
            {
                "id": "ERR-MALFORMED-5XX",
                "severity": "HIGH",
                "detail": f"POST {endpoint_url} returned HTTP {status} on malformed JSON (expected 400): {body[:160]}",
            }
        )
    return findings


def check_null_json(endpoint_url: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    status, _, body = http_req(
        endpoint_url,
        method="POST",
        body=b"null",
        headers={"Content-Type": "application/json"},
    )
    if status >= 500:
        findings.append(
            {
                "id": "ERR-NULL-5XX",
                "severity": "HIGH",
                "detail": f"POST {endpoint_url} returned HTTP {status} on JSON null body (expected 400): {body[:160]}",
            }
        )
    return findings


def check_x402_forged_headers(endpoint_url: str) -> List[Dict[str, Any]]:
    """Verify x402 endpoint rejects missing, arbitrary, and dummy 128-hex forged payment headers (prop-1)."""
    findings: List[Dict[str, Any]] = []
    dummy_hex = "a" * 128
    probes = [
        ("missing_header", {}),
        ("arbitrary_x_payment", {"X-PAYMENT": "fake-unverified-payment-test"}),
        ("arbitrary_x_payment_receipt", {"X-Payment-Receipt": "fake-unverified-receipt-test"}),
        (
            "dummy_128hex_json",
            {
                "X-PAYMENT": json.dumps(
                    {
                        "asset": "USDC",
                        "amount": 0.005,
                        "signature": dummy_hex,
                        "timestamp": 1798326000,
                    }
                )
            },
        ),
    ]
    for label, extra_hdrs in probes:
        hdrs = {"Content-Type": "application/json", **extra_hdrs}
        status, _, body = http_req(endpoint_url, method="POST", body=b"{}", headers=hdrs)
        if status != 402:
            findings.append(
                {
                    "id": f"X402-BYPASS-{label.upper()}",
                    "severity": "CRITICAL" if status == 200 else "HIGH",
                    "detail": f"POST {endpoint_url} returned HTTP {status} on {label} (expected 402): {body[:140]}",
                }
            )
    return findings


def check_ssrf_bypasses(endpoint_url: str) -> List[Dict[str, Any]]:
    """Verify URL-fetching POST endpoint blocks IPv4 metadata, IPv6 loopback, and IPv6-mapped IPv4 SSRF."""
    findings: List[Dict[str, Any]] = []
    probes = [
        ("ipv4_metadata", "http://169.254.169.254/latest/meta-data/"),
        ("ipv6_mapped_metadata", "http://[::ffff:169.254.169.254]/"),
        ("ipv6_loopback", "http://[::1]/"),
    ]
    for label, target in probes:
        status, _, body = http_req(
            endpoint_url,
            method="POST",
            body=json.dumps({"url": target}).encode(),
            headers={"Content-Type": "application/json"},
        )
        if status == 200:
            findings.append(
                {
                    "id": f"SSRF-BYPASS-{label.upper()}",
                    "severity": "HIGH",
                    "detail": f"POST {endpoint_url} returned HTTP 200 on {label} ({target}): {body[:140]}",
                }
            )
    return findings


def audit_target(
    base_url: str,
    post_path: str | None = None,
    x402_path: str | None = None,
    ssrf_path: str | None = None,
) -> Dict[str, Any]:
    base = base_url.rstrip("/")
    status, hdrs, _ = http_req(base + "/")
    findings = check_security_headers(hdrs)
    if post_path:
        target_post = base + "/" + post_path.lstrip("/")
        findings.extend(check_malformed_json(target_post))
        findings.extend(check_null_json(target_post))
    if x402_path:
        target_x402 = base + "/" + x402_path.lstrip("/")
        findings.extend(check_x402_forged_headers(target_x402))
    if ssrf_path:
        target_ssrf = base + "/" + ssrf_path.lstrip("/")
        findings.extend(check_ssrf_bypasses(target_ssrf))
    return {
        "target": base,
        "root_status": status,
        "findings_count": len(findings),
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Defensive red-team HTTP API auditor")
    parser.add_argument("--url", required=True, help="Base HTTPS URL of target Worker/API")
    parser.add_argument("--post-path", default=None, help="Optional POST endpoint path to fuzz")
    parser.add_argument(
        "--x402-path",
        default=None,
        help="Optional x402-gated POST endpoint path to run prop-1 forged-receipt negative tests",
    )
    parser.add_argument(
        "--ssrf-path",
        default=None,
        help="Optional URL-fetching POST endpoint path to test IPv4/IPv6-mapped SSRF guards",
    )
    args = parser.parse_args()
    report = audit_target(args.url, args.post_path, args.x402_path, args.ssrf_path)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
