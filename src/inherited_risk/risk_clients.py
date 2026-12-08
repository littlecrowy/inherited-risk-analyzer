"""Lightweight stdlib clients for OpenSSF Scorecard API and OSV.dev API."""

from __future__ import annotations

import http.client
import json
import time
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

SCORECARD_API_BASE = "https://api.securityscorecards.dev/projects/github.com"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


@dataclass(frozen=True)
class ScorecardResult:
    github_repo: str
    score: float | None
    date: str | None
    checks: dict[str, int]
    error: str | None = None


def fetch_scorecard(
    github_repo: str, timeout: float = 15.0, retries: int = 2
) -> ScorecardResult:
    """Query the public OpenSSF Scorecard REST API for a GitHub repository with retries."""
    url = f"{SCORECARD_API_BASE}/{github_repo}"
    req = Request(url, headers={"User-Agent": "inherited-risk-analyzer/0.3"})
    last_err: str | None = None
    payload: dict[str, Any] | None = None

    for attempt in range(retries + 1):
        try:
            with urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                last_err = None
                break
        except HTTPError as exc:
            if exc.code == 404 or exc.code < 500:
                return ScorecardResult(
                    github_repo=github_repo,
                    score=None,
                    date=None,
                    checks={},
                    error=f"HTTP {exc.code}",
                )
            last_err = f"HTTP {exc.code}"
        except (URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last_err = str(exc)
        if attempt < retries:
            time.sleep(0.6 * (attempt + 1))

    if payload is None:
        return ScorecardResult(
            github_repo=github_repo,
            score=None,
            date=None,
            checks={},
            error=last_err or "unknown error",
        )

    checks: dict[str, int] = {}
    for chk in payload.get("checks", []) or []:
        name = chk.get("name")
        score = chk.get("score")
        if name is not None and isinstance(score, int):
            checks[name] = score

    return ScorecardResult(
        github_repo=github_repo,
        score=payload.get("score"),
        date=payload.get("date"),
        checks=checks,
    )


def fetch_osv_batch(
    purls: list[str], timeout: float = 20.0, retries: int = 2
) -> dict[str, list[str]]:
    """Query OSV.dev batch API for known vulnerability IDs per PURL with retries."""
    if not purls:
        return {}

    body = json.dumps({"queries": [{"package": {"purl": p}} for p in purls]}).encode(
        "utf-8"
    )
    req = Request(
        OSV_BATCH_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "inherited-risk-analyzer/0.3",
        },
        method="POST",
    )
    payload: dict[str, Any] | None = None
    for attempt in range(retries + 1):
        try:
            with urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                break
        except (
            HTTPError,
            URLError,
            TimeoutError,
            json.JSONDecodeError,
            OSError,
            http.client.HTTPException,
        ):
            if attempt < retries:
                time.sleep(0.8 * (attempt + 1))

    if payload is None:
        return {p: [] for p in purls}

    results = payload.get("results", []) or []
    vuln_map: dict[str, list[str]] = {}
    for purl, entry in zip(purls, results):
        vulns = [v.get("id", "") for v in (entry.get("vulns") or []) if v.get("id")]
        vuln_map[purl] = vulns
    return vuln_map
