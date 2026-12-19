#!/usr/bin/env python3
"""Check a website's HTTP response for common security headers.

Only scan sites you own or have permission to test.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

CHECKS = {
    "Strict-Transport-Security": "Add 'max-age=31536000; includeSubDomains' to enforce HTTPS.",
    "Content-Security-Policy": "Define a policy to limit where scripts and content load from.",
    "X-Content-Type-Options": "Set to 'nosniff' to stop MIME type sniffing.",
    "X-Frame-Options": "Set to 'DENY' or 'SAMEORIGIN', or use CSP frame-ancestors.",
    "Referrer-Policy": "Set to 'strict-origin-when-cross-origin' or stricter.",
    "Permissions-Policy": "Disable browser features the site does not need.",
}


def evaluate(headers, https=True):
    """Return a list of results, one per checked header."""
    found = {name.lower(): value.strip() for name, value in headers.items()}
    csp = found.get("content-security-policy", "")
    results = []
    for name, advice in CHECKS.items():
        value = found.get(name.lower(), "")
        ok = bool(value)
        if name == "Strict-Transport-Security":
            match = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
            # Browsers ignore this header when it is sent over plain HTTP.
            ok = https and bool(match) and int(match.group(1)) > 0
        elif name == "X-Content-Type-Options":
            ok = value.lower() == "nosniff"
        elif name == "X-Frame-Options":
            directives = [d.strip().lower().split(" ")[0] for d in csp.split(";")]
            ok = value.upper() in ("DENY", "SAMEORIGIN") or "frame-ancestors" in directives
        results.append({"header": name, "ok": ok, "value": value, "advice": "" if ok else advice})
    return results


def fetch(url, timeout=10):
    """Return (final_url, headers). Error pages are checked too."""
    request = urllib.request.Request(url, headers={"User-Agent": "header-check/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.geturl(), response.headers
    except urllib.error.HTTPError as error:
        with error:
            return error.geturl(), error.headers


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check a site for common security headers.")
    parser.add_argument("url", help="for example https://example.com")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args(argv)

    url = args.url if "://" in args.url else "https://" + args.url
    if urlparse(url).scheme not in ("http", "https"):
        parser.error("only http and https URLs are supported")
    try:
        final_url, headers = fetch(url, args.timeout)
    except (OSError, ValueError) as error:
        print(f"Could not check {url}: {error}", file=sys.stderr)
        return 2

    results = evaluate(headers, https=final_url.startswith("https://"))
    passed = sum(r["ok"] for r in results)
    if args.json:
        print(json.dumps({"url": final_url, "passed": passed, "total": len(results), "results": results}, indent=2))
    else:
        print(f"{final_url}\n")
        for r in results:
            print(f"[{'PASS' if r['ok'] else 'FAIL'}] {r['header']}")
            if r["advice"]:
                print(f"       {r['advice']}")
        print(f"\nScore: {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
