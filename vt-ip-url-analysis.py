#!/usr/bin/env python3
"""Look up IP addresses and URLs on VirusTotal API v3 and write report.html.

Based on the MIT script by Brett Fullam (2022).
Copyright (c) 2026 Christopher Urias.

The API key is read from VT_API_KEY or API_KEY1, or from a .env file.
It is never written into this file.
"""

from __future__ import annotations

import argparse
import base64
import html
import ipaddress
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path

import requests

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional when the key is already in the environment
    def load_dotenv() -> bool:
        return False

VT_API = "https://www.virustotal.com/api/v3"
VERSION = "3.0"


class LookupError(Exception):
    """One target could not be checked. The rest of the list can continue."""


def api_key() -> str:
    load_dotenv()
    key = os.getenv("VT_API_KEY") or os.getenv("API_KEY1") or ""
    key = key.strip()
    if not key:
        raise LookupError("Set VT_API_KEY or API_KEY1. Do not store the key in this file.")
    return key


def read_lines(path: str) -> list[str]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LookupError(f"Could not read {path}: {exc}") from exc
    lines = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def public_ip(value: str) -> str:
    try:
        parsed = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise LookupError(f"{value!r} is not an IP address") from exc
    not_public = (
        ipaddress.ip_network("100.64.0.0/10"),
        ipaddress.ip_network("192.88.99.0/24"),
    )
    if (
        parsed.is_private
        or parsed.is_loopback
        or parsed.is_multicast
        or parsed.is_unspecified
        or parsed.is_reserved
        or parsed.is_link_local
        or any(parsed in network for network in not_public)
    ):
        raise LookupError(f"{parsed} is not a public address, so it was not sent to VirusTotal")
    return str(parsed)


def normalize_url(value: str) -> str:
    text = value.strip()
    if any(ch.isspace() for ch in text) or text.startswith("://"):
        raise LookupError(f"skipped invalid URL {value!r}")
    candidate = text if "://" in text else "http://" + text
    parsed = urllib.parse.urlparse(candidate)
    host = parsed.hostname or ""
    if parsed.scheme not in ("http", "https") or "." not in host or " " in text:
        raise LookupError(f"skipped invalid URL {value!r}")
    # Reject scheme typos such as ttp:// and htt:// instead of extracting a hostname from them.
    if "://" in text and not text.lower().startswith(("http://", "https://")):
        raise LookupError(f"skipped invalid URL {value!r}")
    return text


def classify(value: str) -> tuple[str, str]:
    text = value.strip()
    if "://" not in text:
        try:
            return "ip", public_ip(text)
        except LookupError as ip_error:
            if "not a public address" in str(ip_error) or _looks_like_ip(text):
                raise
    return "url", normalize_url(text)


def _looks_like_ip(value: str) -> bool:
    token = value.strip()
    if token.count(".") == 3 and all(part.isdigit() for part in token.split(".")):
        return True
    return ":" in token and all(ch in "0123456789abcdefABCDEF:" for ch in token)


def url_id(url: str) -> str:
    encoded = url if "://" in url else "http://" + url
    return base64.urlsafe_b64encode(encoded.encode()).decode().strip("=")


def vt_get(path: str, key: str, timeout: float) -> dict:
    response = requests.get(
        VT_API + path,
        headers={"Accept": "application/json", "x-apikey": key},
        timeout=timeout,
        allow_redirects=False,
    )
    if response.status_code == 429:
        try:
            wait = int(response.headers.get("Retry-After", "20"))
        except ValueError:
            wait = 20
        wait = min(max(wait, 1), 60)
        time.sleep(wait)
        response = requests.get(
            VT_API + path,
            headers={"Accept": "application/json", "x-apikey": key},
            timeout=timeout,
            allow_redirects=False,
        )
    if response.status_code == 404:
        raise LookupError("VirusTotal has no report for this target")
    if response.status_code in (301, 302, 303, 307, 308):
        raise LookupError(f"VirusTotal returned a redirect ({response.status_code})")
    if response.status_code != 200:
        detail = response.text.strip().replace("\n", " ")[:240]
        raise LookupError(f"VirusTotal HTTP {response.status_code}: {detail}")
    try:
        payload = response.json()
    except json.JSONDecodeError as exc:
        raise LookupError("VirusTotal returned invalid JSON") from exc
    if not isinstance(payload.get("data"), dict):
        raise LookupError("VirusTotal response had no data")
    return payload


def community_score(stats: dict) -> str:
    malicious = int(stats.get("malicious") or 0)
    total = 0
    for name in ("harmless", "malicious", "suspicious", "undetected", "timeout"):
        total += int(stats.get(name) or 0)
    return f"{malicious}/{total} security vendors flagged this as malicious"


def analysis_time(epoch) -> str:
    if not isinstance(epoch, (int, float)):
        return "not available"
    return time.strftime("%c", time.localtime(epoch))


def lookup(kind: str, target: str, key: str, timeout: float) -> dict:
    if kind == "ip":
        payload = vt_get("/ip_addresses/" + urllib.parse.quote(target), key, timeout)
        link = "https://www.virustotal.com/gui/ip-address/" + urllib.parse.quote(target)
    else:
        identifier = url_id(target)
        payload = vt_get("/urls/" + identifier, key, timeout)
        link = "https://www.virustotal.com/gui/url/" + identifier
    attributes = payload["data"].get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    rows = [
        ("community score", community_score(stats)),
        ("last analysis", analysis_time(attributes.get("last_analysis_date"))),
        ("reputation", str(attributes.get("reputation", ""))),
        ("VirusTotal report", link),
    ]
    if kind == "ip":
        rows.extend(
            [
                ("country", str(attributes.get("country") or "")),
                ("network", str(attributes.get("network") or "")),
                ("as owner", str(attributes.get("as_owner") or "")),
                ("ASN", str(attributes.get("asn") or "")),
            ]
        )
    else:
        rows.extend(
            [
                ("final URL", str(attributes.get("last_final_url") or target)),
                ("title", str(attributes.get("title") or "")),
                ("times submitted", str(attributes.get("times_submitted") or "")),
            ]
        )
    return {"title": target, "rows": rows, "link": link}


def render_section(result: dict) -> str:
    body = [
        "<h2>",
        html.escape(result["title"]),
        "</h2>",
        "<table>",
        "<tr><th>Field</th><th>Value</th></tr>",
    ]
    for label, value in result["rows"]:
        safe_label = html.escape(str(label))
        if label == "VirusTotal report" and str(value).startswith("https://www.virustotal.com/"):
            safe_value = f'<a href="{html.escape(str(value), quote=True)}">{html.escape(str(value))}</a>'
        else:
            safe_value = html.escape(str(value))
        body.append(f"<tr><td>{safe_label}</td><td>{safe_value}</td></tr>")
    body.append("</table>")
    return "\n".join(body)


def render_note(message: str) -> str:
    return "<p>" + html.escape(message) + "</p>"


def write_report(sections: list[str], when: str, destination: Path) -> None:
    document = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VirusTotal analysis report</title>
<style>
body {{ font-family: sans-serif; color: #1d262e; margin: 24px; }}
h1 {{ font-size: 1.25em; }}
h2 {{ font-size: 1em; margin-top: 28px; }}
p, h1, h2 {{ max-width: 780px; }}
table {{ text-align: left; width: 90%; max-width: 780px; border-collapse: collapse; margin-bottom: 24px; }}
th, td {{ border-bottom: 1px solid #ddd; padding: 8px 10px; vertical-align: top; }}
td:first-child {{ white-space: nowrap; color: #445; }}
</style>
</head>
<body>
<h1>VirusTotal analysis report</h1>
<p>API v3. {when}</p>
{sections}
</body>
</html>
""".format(when=html.escape(when), sections="\n".join(sections))
    destination.write_text(document, encoding="utf-8")


def collect(values: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
    ready = []
    notes = []
    for value in values:
        try:
            ready.append(classify(value))
        except LookupError as exc:
            notes.append(str(exc))
    return ready, notes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Look up IP addresses and URLs on VirusTotal API v3 and write report.html."
    )
    parser.add_argument("-s", "--single-entry", help="one public IP address or URL")
    parser.add_argument("-i", "--ip-list", help="text file with one IP address per line")
    parser.add_argument("-u", "--url-list", help="text file with one URL or hostname per line")
    parser.add_argument("-o", "--output", default="report.html", help="HTML report path. Default: report.html")
    parser.add_argument("--delay", type=float, default=0.0, help="seconds to wait between lookups. Default: 0")
    parser.add_argument("--timeout", type=float, default=30.0, help="HTTP timeout in seconds. Default: 30")
    parser.add_argument("-V", "--version", action="store_true", help="show the script version")
    return parser


def targets_from_args(args) -> list[str]:
    found = []
    if args.single_entry:
        found.append(args.single_entry.strip())
    if args.ip_list:
        found.extend(read_lines(args.ip_list))
    if args.url_list:
        found.extend(read_lines(args.url_list))
    return found


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.version and not (args.single_entry or args.ip_list or args.url_list):
        print(f"VT API v3 IP address and URL analysis {VERSION}")
        return 0
    if args.delay < 0 or args.timeout <= 0:
        print("delay cannot be negative and timeout must be greater than 0", file=sys.stderr)
        return 1
    try:
        requested = targets_from_args(args)
    except LookupError as exc:
        print(exc, file=sys.stderr)
        return 1
    if not requested:
        build_parser().print_help(sys.stderr)
        return 1
    ready, notes = collect(requested)
    for note in notes:
        print(note, file=sys.stderr)
    if not ready and notes:
        write_report([render_note(note) for note in notes], time.strftime("%c"), Path(args.output))
        print(f"Wrote {args.output}")
        return 1
    try:
        key = api_key()
    except LookupError as exc:
        print(exc, file=sys.stderr)
        return 1

    sections = [render_note(note) for note in notes]
    failures = len(notes)
    for index, (kind, target) in enumerate(ready):
        if index and args.delay:
            time.sleep(args.delay)
        try:
            result = lookup(kind, target, key, args.timeout)
        except LookupError as exc:
            failures += 1
            message = f"{target}: {exc}"
            print(message, file=sys.stderr)
            sections.append(render_note(message))
            continue
        except requests.RequestException as exc:
            failures += 1
            message = f"{target}: could not reach VirusTotal ({exc.__class__.__name__})"
            print(message, file=sys.stderr)
            sections.append(render_note(message))
            continue
        print(f"{target}: {result['rows'][0][1]}")
        sections.append(render_section(result))
    write_report(sections, time.strftime("%c"), Path(args.output))
    print(f"Wrote {args.output}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
