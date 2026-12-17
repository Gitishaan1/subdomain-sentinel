#!/usr/bin/env python3
"""Scoped subdomain discovery, HTTP metadata probing, and Telegram alerts."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
SCOPE_FILE = ROOT / "config" / "scope.txt"
RESTRICTIONS_FILE = ROOT / "config" / "restrictions.txt"
DATA_DIR = ROOT / "data"
KNOWN_FILE = DATA_DIR / "known_subdomains.txt"
PROBE_FILE = DATA_DIR / "latest_probe.jsonl"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def read_scope() -> tuple[list[str], list[str]]:
    if not SCOPE_FILE.is_file() or not RESTRICTIONS_FILE.is_file():
        raise RuntimeError("Scope or restrictions file is missing; refusing to run.")

    # Read the restrictions on every run. They are a required policy input.
    restrictions = RESTRICTIONS_FILE.read_text(encoding="utf-8")
    if not restrictions.strip():
        raise RuntimeError("Restrictions file is empty; refusing to run.")

    section = None
    included: list[str] = []
    excluded: list[str] = []
    for raw in SCOPE_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        if line in ("[include]", "[exclude]"):
            section = line
            continue
        if section not in ("[include]", "[exclude]"):
            raise RuntimeError(f"Invalid scope entry outside a section: {raw}")
        if not DOMAIN_RE.fullmatch(line):
            raise RuntimeError(f"Invalid domain in scope file: {line}")
        (included if section == "[include]" else excluded).append(line)

    if not included:
        raise RuntimeError("No authorized root domains configured in [include].")
    return sorted(set(included)), sorted(set(excluded))


def is_in_scope(host: str, included: list[str], excluded: list[str]) -> bool:
    host = host.rstrip(".").lower()
    if not DOMAIN_RE.fullmatch(host):
        return False
    if any(host == item or host.endswith("." + item) for item in excluded):
        return False
    return any(host == root or host.endswith("." + root) for root in included)


def run_tool(command: list[str]) -> str:
    result = subprocess.run(
        command, check=False, capture_output=True, text=True, timeout=900
    )
    if result.returncode != 0:
        detail = result.stderr.strip()[-1500:]
        raise RuntimeError(f"Command failed ({result.returncode}): {' '.join(command)}\n{detail}")
    return result.stdout


def discover(domains: list[str], included: list[str], excluded: list[str]) -> set[str]:
    found: set[str] = set()
    for domain in domains:
        output = run_tool(["subfinder", "-d", domain, "-silent"])
        for candidate in output.splitlines():
            host = candidate.strip().lower().rstrip(".")
            if is_in_scope(host, included, excluded):
                found.add(host)
        # Include the authorized root itself for HTTP metadata checks.
        if is_in_scope(domain, included, excluded):
            found.add(domain)
    return found


def probe(hosts: list[str]) -> list[dict]:
    if not hosts:
        return []
    output = run_tool([
        "httpx", "-silent", "-json", "-status-code", "-title",
        "-tech-detect", "-follow-host-redirects", "-no-color",
        "-list", "-"
    ]) if False else None

    # Feed hosts through stdin; no shell is used.
    result = subprocess.run(
        ["httpx", "-silent", "-json", "-status-code", "-title", "-tech-detect", "-no-color"],
        input="\n".join(hosts) + "\n",
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"httpx failed: {result.stderr.strip()[-1500:]}")
    records = []
    for line in result.stdout.splitlines():
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def send_telegram(message: str) -> None:
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        print("Telegram secrets not configured; skipping notification.")
        return
    response = requests.post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        json={"chat_id": chat_id, "text": message, "disable_web_page_preview": True},
        timeout=20,
    )
    response.raise_for_status()


def main() -> int:
    included, excluded = read_scope()
    if not shutil.which("subfinder") or not shutil.which("httpx"):
        raise RuntimeError("Required tools not found: install subfinder and httpx.")

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    previous = set(KNOWN_FILE.read_text(encoding="utf-8").splitlines()) if KNOWN_FILE.exists() else set()
    current = discover(included, included, excluded)
    new_hosts = sorted(current - previous)

    records = probe(sorted(current))
    # Re-check scope on returned URLs/hosts before persisting probe output.
    safe_records = []
    for record in records:
        host = (record.get("host") or "").lower().rstrip(".")
        if is_in_scope(host, included, excluded):
            safe_records.append(record)

    PROBE_FILE.write_text(
        "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in safe_records),
        encoding="utf-8",
    )
    KNOWN_FILE.write_text("".join(host + "\n" for host in sorted(previous | current)), encoding="utf-8")

    print(f"Run completed at {datetime.now(timezone.utc).isoformat()}")
    print(f"Authorized roots: {len(included)} | discovered in-scope hosts: {len(current)} | new: {len(new_hosts)}")

    if new_hosts:
        message = "SUBDOMAIN-SENTINEL: new in-scope hosts\n\n" + "\n".join(new_hosts)
        send_telegram(message)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
