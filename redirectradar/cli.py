from __future__ import annotations

import argparse
import json
import sys
import urllib.parse

import requests

CANDIDATE_PARAMS = [
    "next",
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "return",
    "returnUrl",
    "return_url",
    "continue",
    "dest",
    "destination",
    "to",
    "out",
]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="redirectradar",
        description="Safe helper to find redirect parameters and observe behavior (does not exploit).",
    )
    p.add_argument("--urls", required=True, help="File with URLs (one per line)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--json", dest="json_out", default=None)
    p.add_argument(
        "--canary",
        default="https://example.com/",
        help="Canary URL used to detect redirect behavior (use a harmless domain)",
    )
    return p


def add_param(url: str, key: str, val: str) -> str:
    parts = urllib.parse.urlsplit(url)
    q = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    q[key] = [val]
    new_q = urllib.parse.urlencode(q, doseq=True)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, new_q, parts.fragment))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    with open(args.urls, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]

    s = requests.Session()
    out = []

    for u in urls:
        try:
            base = s.get(u, allow_redirects=False, timeout=args.timeout, headers={"User-Agent": "redirectradar/0.1"})
        except Exception as e:
            print(f"[!] {u}: {e}", file=sys.stderr)
            continue

        base_loc = base.headers.get("Location")

        # Only test if URL already has any candidate param OR we can inject one.
        for p in CANDIDATE_PARAMS:
            test_url = add_param(u, p, args.canary)
            try:
                r = s.get(test_url, allow_redirects=False, timeout=args.timeout, headers={"User-Agent": "redirectradar/0.1"})
            except Exception:
                continue

            loc = r.headers.get("Location")
            hit = loc is not None and args.canary.rstrip("/") in loc

            if hit:
                print(f"[REDIRECT] param={p} {test_url} -> {loc}")
                out.append(
                    {
                        "url": u,
                        "test_url": test_url,
                        "param": p,
                        "status": r.status_code,
                        "location": loc,
                        "baseline_status": base.status_code,
                        "baseline_location": base_loc,
                    }
                )
                break

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
