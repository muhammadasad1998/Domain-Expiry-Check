#!/usr/bin/env python3
"""Bulk domain expiry checker using RDAP with WHOIS fallback."""

from __future__ import annotations

import argparse
import csv
import json
import re
import socket
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib import error, parse, request


USER_AGENT = "domain-expiry-checker/1.0"
RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
DEFAULT_TIMEOUT = 15

COMMON_WHOIS_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "info": "whois.afilias.net",
    "biz": "whois.nic.biz",
    "co": "whois.nic.co",
    "io": "whois.nic.io",
    "app": "whois.nic.google",
    "dev": "whois.nic.google",
    "ai": "whois.nic.ai",
    "me": "whois.nic.me",
    "pk": "whois.pknic.net.pk",
    "uk": "whois.nic.uk",
}

EXPIRY_FIELD_PATTERNS = [
    re.compile(r"Registry Expiry Date:\s*(.+)", re.IGNORECASE),
    re.compile(r"Registrar Registration Expiration Date:\s*(.+)", re.IGNORECASE),
    re.compile(r"Expiry Date:\s*(.+)", re.IGNORECASE),
    re.compile(r"Expiration Date:\s*(.+)", re.IGNORECASE),
    re.compile(r"paid-till:\s*(.+)", re.IGNORECASE),
    re.compile(r"expires:\s*(.+)", re.IGNORECASE),
]

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


@dataclass
class DomainResult:
    domain: str
    expiry_date: str | None
    source: str
    status: str
    message: str = ""


def http_get_json(url: str) -> dict:
    req = request.Request(url, headers={"User-Agent": USER_AGENT})
    with request.urlopen(req, timeout=DEFAULT_TIMEOUT) as response:
        charset = response.headers.get_content_charset() or "utf-8"
        return json.loads(response.read().decode(charset))


def normalize_domain(raw: str) -> str:
    value = raw.strip().lower()
    if not value:
        raise ValueError("empty value")

    if "://" in value:
        value = parse.urlsplit(value).netloc or parse.urlsplit(value).path
    value = value.split("/")[0].split(":")[0].strip(".")

    if not DOMAIN_RE.match(value):
        raise ValueError("invalid domain format")

    return value.encode("idna").decode("ascii")


def load_domains(args: argparse.Namespace) -> list[str]:
    seen: set[str] = set()
    domains: list[str] = []

    def add_many(values: Iterable[str]) -> None:
        for raw in values:
            item = raw.strip()
            if not item or item.startswith("#"):
                continue
            domain = normalize_domain(item)
            if domain not in seen:
                seen.add(domain)
                domains.append(domain)

    if args.domains:
        add_many(args.domains)

    if args.input:
        add_many(Path(args.input).read_text(encoding="utf-8").splitlines())

    if not sys.stdin.isatty():
        add_many(sys.stdin.read().splitlines())

    if not domains:
        raise ValueError("no domains provided")

    return domains


def extract_expiry_from_rdap(payload: dict) -> str | None:
    for event in payload.get("events", []):
        action = (event.get("eventAction") or "").lower()
        if "expir" in action:
            return normalize_datetime(event.get("eventDate"))

    for entity in payload.get("entities", []):
        for event in entity.get("events", []):
            action = (event.get("eventAction") or "").lower()
            if "expir" in action:
                return normalize_datetime(event.get("eventDate"))

    for key in ("expiration", "expires", "expiryDate", "expirationDate"):
        if key in payload:
            return normalize_datetime(payload.get(key))

    return None


def normalize_datetime(value: str | None) -> str | None:
    if not value:
        return None

    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"

    patterns = [
        None,
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%d-%b-%Y",
        "%d.%m.%Y",
        "%Y.%m.%d",
    ]

    for pattern in patterns:
        try:
            dt = datetime.fromisoformat(candidate) if pattern is None else datetime.strptime(candidate, pattern)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).date().isoformat()
        except ValueError:
            continue

    return value.strip()


def get_rdap_server(domain: str, cache: dict[str, str | None]) -> str | None:
    tld = domain.rsplit(".", 1)[-1]
    if tld in cache:
        return cache[tld]

    payload = http_get_json(RDAP_BOOTSTRAP_URL)
    for service_tlds, urls in payload.get("services", []):
        if tld in service_tlds and urls:
            cache[tld] = urls[0].rstrip("/")
            return cache[tld]

    cache[tld] = None
    return None


def query_rdap(domain: str, cache: dict[str, str | None]) -> DomainResult:
    server = get_rdap_server(domain, cache)
    if not server:
        return DomainResult(domain, None, "rdap", "error", "RDAP server not found for TLD")

    url = f"{server}/domain/{parse.quote(domain)}"
    try:
        payload = http_get_json(url)
    except error.HTTPError as exc:
        return DomainResult(domain, None, "rdap", "error", f"HTTP {exc.code}")
    except Exception as exc:  # noqa: BLE001
        return DomainResult(domain, None, "rdap", "error", str(exc))

    expiry = extract_expiry_from_rdap(payload)
    if expiry:
        return DomainResult(domain, expiry, "rdap", "ok")
    return DomainResult(domain, None, "rdap", "error", "Expiry date not present in RDAP response")


def query_whois(domain: str) -> DomainResult:
    tld = domain.rsplit(".", 1)[-1]
    server = COMMON_WHOIS_SERVERS.get(tld)
    if not server:
        return DomainResult(domain, None, "whois", "error", "WHOIS fallback not configured for TLD")

    try:
        with socket.create_connection((server, 43), timeout=DEFAULT_TIMEOUT) as conn:
            conn.sendall((domain + "\r\n").encode("ascii"))
            chunks: list[bytes] = []
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                chunks.append(data)
    except Exception as exc:  # noqa: BLE001
        return DomainResult(domain, None, "whois", "error", str(exc))

    payload = b"".join(chunks).decode("utf-8", errors="replace")
    for pattern in EXPIRY_FIELD_PATTERNS:
        match = pattern.search(payload)
        if match:
            expiry = normalize_datetime(match.group(1))
            return DomainResult(domain, expiry, "whois", "ok")

    return DomainResult(domain, None, "whois", "error", "Expiry date not found in WHOIS response")


def check_domains(domains: list[str]) -> list[DomainResult]:
    cache: dict[str, str | None] = {}
    results: list[DomainResult] = []

    for domain in domains:
        rdap_result = query_rdap(domain, cache)
        if rdap_result.status == "ok":
            results.append(rdap_result)
            continue

        whois_result = query_whois(domain)
        if whois_result.status == "ok":
            results.append(whois_result)
            continue

        message = f"RDAP: {rdap_result.message}; WHOIS: {whois_result.message}"
        results.append(DomainResult(domain, None, "none", "error", message))

    return results


def write_csv(path: Path, results: list[DomainResult]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["domain", "expiry_date", "source", "status", "message"])
        writer.writeheader()
        for result in results:
            writer.writerow(asdict(result))


def write_json(path: Path, results: list[DomainResult]) -> None:
    path.write_text(
        json.dumps([asdict(result) for result in results], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def print_table(results: list[DomainResult]) -> None:
    headers = ("Domain", "Expiry Date", "Source", "Status", "Message")
    rows = [
        (
            result.domain,
            result.expiry_date or "-",
            result.source,
            result.status,
            result.message or "-",
        )
        for result in results
    ]
    widths = [len(title) for title in headers]
    for row in rows:
        for idx, value in enumerate(row):
            widths[idx] = max(widths[idx], len(value))

    def fmt(row: tuple[str, ...]) -> str:
        return " | ".join(value.ljust(widths[idx]) for idx, value in enumerate(row))

    separator = "-+-".join("-" * width for width in widths)
    print(fmt(headers))
    print(separator)
    for row in rows:
        print(fmt(row))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check domain expiry dates in bulk using RDAP with WHOIS fallback."
    )
    parser.add_argument("domains", nargs="*", help="One or more domain names")
    parser.add_argument("-i", "--input", help="Text file containing one domain per line")
    parser.add_argument("--csv", dest="csv_path", help="Write results to a CSV file")
    parser.add_argument("--json", dest="json_path", help="Write results to a JSON file")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        domains = load_domains(args)
        results = check_domains(domains)
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print_table(results)

    if args.csv_path:
        write_csv(Path(args.csv_path), results)
    if args.json_path:
        write_json(Path(args.json_path), results)

    return 0 if any(result.status == "ok" for result in results) else 2


if __name__ == "__main__":
    raise SystemExit(main())
