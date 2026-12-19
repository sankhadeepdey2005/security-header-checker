# Security Header Checker

A small Python command-line tool that checks a website for common HTTP security headers and explains how to fix the missing ones. It needs Python 3.9 or newer and no extra packages.

## Usage

```bash
python header_check.py https://example.com
python header_check.py https://example.com --json
```

## What it checks

| Header | Helps protect against |
| --- | --- |
| Strict-Transport-Security | HTTPS downgrade attacks |
| Content-Security-Policy | Cross-site scripting and content injection |
| X-Content-Type-Options | MIME type sniffing |
| X-Frame-Options or CSP `frame-ancestors` | Clickjacking |
| Referrer-Policy | Leaking URLs to other sites |
| Permissions-Policy | Misuse of browser features |

Exit codes: `0` all checks pass, `1` something is missing, `2` the site could not be reached.

## Tests

```bash
python -m unittest -v
```

## Limits

A pass means the header is present with a sensible basic value. It does not prove the policy is strong or the site is secure.

## Responsible use

Only test sites you own or have permission to test.
