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


def audit_target(base_url: str, post_path: str | None = None) -> Dict[str, Any]:
    base = base_url.rstrip("/")
    status, hdrs, _ = http_req(base + "/")
    findings = check_security_headers(hdrs)
    if post_path:
        target_post = base + "/" + post_path.lstrip("/")
        findings.extend(check_malformed_json(target_post))
        findings.extend(check_null_json(target_post))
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
    args = parser.parse_args()
    report = audit_target(args.url, args.post_path)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
