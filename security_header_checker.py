#!/usr/bin/env python3
"""
HTTP Security Header Checker
Checks a URL for common HTTP security headers and reports missing/weak values.

Usage examples:
    python3 security_header_checker.py https://example.com
    python3 security_header_checker.py https://example.com --format json --out results.json
    python3 security_header_checker.py urls.txt --batch

Educational use only.
"""

import argparse
import requests
import sys
import json
import csv
from urllib.parse import urlparse

# Headers to check and short descriptions
CHECKS = {
    "Strict-Transport-Security": "Enforces HTTPS (HSTS).",
    "Content-Security-Policy": "Controls allowed sources for content (CSP).",
    "X-Frame-Options": "Prevents clickjacking (DENY or SAMEORIGIN).",
    "X-Content-Type-Options": "Prevents MIME sniffing (nosniff).",
    "Referrer-Policy": "Controls Referer header information.",
    "Permissions-Policy": "Controls access to powerful browser features.",
    "X-XSS-Protection": "Legacy XSS protection header (mostly deprecated).",
    "Expect-CT": "Certificate transparency enforcement (optional).",
    # Add more headers here if desired
}

DEFAULT_TIMEOUT = 8


def normalize_url(u):
    """Ensure URL has scheme; if file path provided (batch), caller will handle."""
    p = urlparse(u)
    if p.scheme:
        return u
    return "http://" + u


def analyze_headers(resp):
    """Return dict with header presence and notable weaknesses/notes."""
    headers = {k: v for k, v in resp.headers.items()}
    result = {}
    for header, desc in CHECKS.items():
        value = headers.get(header)
        present = bool(value)
        notes = []
        if not present:
            notes.append("Missing")
        else:
            val = value.strip()
            # some quick heuristics for weak/missing values
            if header == "Strict-Transport-Security":
                # look for max-age and includeSubDomains
                if "max-age" not in val.lower():
                    notes.append("No max-age")
                else:
                    try:
                        # naive parse of max-age to check it's reasonably long
                        parts = [p.strip() for p in val.split(";")]
                        mx = next((p for p in parts if p.lower().startswith("max-age")), None)
                        if mx:
                            _, num = mx.split("=")
                            if int(num) < 31536000:  # less than 1 year
                                notes.append("HSTS max-age < 1 year")
                    except Exception:
                        notes.append("Could not parse max-age")
                if "includesubdomains" not in val.lower():
                    notes.append("Missing includeSubDomains")
                if "preload" not in val.lower():
                    notes.append("Consider adding 'preload' for HSTS preload list")
            elif header == "Content-Security-Policy":
                # crude checks for unsafe-inline or wildcard sources
                if "'unsafe-inline'" in val or "'unsafe-eval'" in val:
                    notes.append("Has unsafe-inline or unsafe-eval")
                if "*" in val:
                    notes.append("Contains wildcard '*' in policy (overly permissive)")
            elif header == "X-Frame-Options":
                if val.lower() not in ("deny", "sameorigin"):
                    notes.append(f"Unusual value: {val}")
            elif header == "X-Content-Type-Options":
                if val.lower() != "nosniff":
                    notes.append(f"Recommend 'nosniff'; current: {val}")
            elif header == "X-XSS-Protection":
                if val and ("1; mode=block" not in val and "0" not in val):
                    notes.append(f"Non-standard value: {val}")
            # other header-specific heuristics could be added
        result[header] = {"present": present, "value": headers.get(header, ""), "notes": notes, "description": desc}
    # Additional general checks
    result["_server_header"] = {"value": headers.get("Server", ""), "notes": []}
    return result


def check_url(url, timeout=DEFAULT_TIMEOUT, allow_redirects=True, verify=True):
    url = normalize_url(url)
    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=allow_redirects, verify=verify)
    except requests.exceptions.SSLError:
        # try again without verification (report SSL problem)
        try:
            resp = requests.get(url, timeout=timeout, allow_redirects=allow_redirects, verify=False)
            ssl_ok = False
        except Exception as e:
            return {"url": url, "error": f"SSL error and retry failed: {e}"}
    except Exception as e:
        return {"url": url, "error": str(e)}

    analysis = analyze_headers(resp)
    summary = {
        "url": url,
        "status_code": resp.status_code,
        "final_url": resp.url,
        "headers": analysis,
        "server": resp.headers.get("Server", ""),
    }
    return summary


def output_results(results, out_format="text", out_file=None):
    if out_format == "json":
        text = json.dumps(results, indent=2)
        if out_file:
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(text)
            print(f"[+] Saved JSON results to {out_file}")
        else:
            print(text)
    elif out_format == "csv":
        # flatten some fields for CSV: url, status_code, missing_headers (comma list)
        rows = []
        for r in results if isinstance(results, list) else [results]:
            missing = [h for h, v in r["headers"].items() if h in CHECKS and not v["present"]]
            rows.append({
                "url": r["url"],
                "status_code": r.get("status_code", ""),
                "final_url": r.get("final_url", ""),
                "missing_headers": ";".join(missing),
                "server": r.get("server", "")
            })
        if out_file:
            with open(out_file, "w", newline='', encoding="utf-8") as csvfile:
                fieldnames = ["url", "status_code", "final_url", "missing_headers", "server"]
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                for row in rows:
                    writer.writerow(row)
            print(f"[+] Saved CSV results to {out_file}")
        else:
            writer = csv.DictWriter(sys.stdout, fieldnames=["url", "status_code", "final_url", "missing_headers", "server"])
            writer.writeheader()
            for row in rows:
                writer.writerow(row)
    else:
        # human-readable text
        for r in results if isinstance(results, list) else [results]:
            if "error" in r:
                print(f"[!] {r['url']} - ERROR: {r['error']}")
                continue
            print("=" * 80)
            print(f"URL: {r['url']}")
            print(f"Final URL: {r.get('final_url')}")
            print(f"HTTP Status: {r.get('status_code')}")
            print(f"Server: {r.get('server')}\n")
            missing = [h for h, v in r["headers"].items() if h in CHECKS and not v["present"]]
            if missing:
                print("[!] Missing important headers:", ", ".join(missing))
            else:
                print("[+] All checked headers present (may still be weak)")
            print("\nHeader details:")
            for h in CHECKS:
                v = r["headers"].get(h, {"present": False})
                present = v["present"]
                val = v.get("value", "")
                notes = v.get("notes", [])
                print(f" - {h}: {'Present' if present else 'MISSING'}")
                if present:
                    print(f"    Value: {val}")
                if notes:
                    print(f"    Notes: {'; '.join(notes)}")
            print("\n")


def read_urls_from_file(path):
    urls = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s and not s.startswith("#"):
                urls.append(s)
    return urls


def main():
    parser = argparse.ArgumentParser(description="HTTP Security Header Checker")
    parser.add_argument("target", help="Target URL (or path to file with URLs when --batch)")
    parser.add_argument("--batch", help="Treat target as a file containing newline-separated URLs", action="store_true")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text", help="Output format")
    parser.add_argument("--out", help="Write output to file (JSON or CSV depending on --format)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Request timeout in seconds")
    parser.add_argument("--no-verify", action="store_true", help="Disable SSL certificate verification")
    args = parser.parse_args()

    targets = []
    if args.batch:
        try:
            targets = read_urls_from_file(args.target)
        except Exception as e:
            print("Failed to read file:", e, file=sys.stderr)
            sys.exit(1)
    else:
        targets = [args.target]

    results = []
    for t in targets:
        print(f"[+] Checking {t} ...")
        res = check_url(t, timeout=args.timeout, verify=(not args.no_verify))
        results.append(res)

    output_results(results if len(results) > 1 else results[0], out_format=args.format, out_file=args.out)


if __name__ == "__main__":
    main()
