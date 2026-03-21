from __future__ import annotations

import asyncio
from dataclasses import dataclass
from time import monotonic
from typing import Any, Dict, List, Optional

import httpx
from loguru import logger

from app.models.scan import Finding, Scan
from app.scanner.payloads import (
    SQLI_PAYLOADS,
    XSS_PAYLOADS,
    OPEN_REDIRECT_PAYLOADS,
    IDOR_NUMERIC_OFFSETS,
)
from app.utils.config import settings
from app.utils.risk import compute_risk_score, get_fix_suggestion


@dataclass
class RequestContext:
    url: str
    method: str
    headers: Dict[str, str]
    json: Optional[Dict[str, Any]]


async def _send_request(client: httpx.AsyncClient, ctx: RequestContext) -> tuple[httpx.Response | None, float]:
    start = monotonic()
    try:
        response = await client.request(
            ctx.method,
            ctx.url,
            headers=ctx.headers,
            json=ctx.json,
            timeout=settings.HTTP_TIMEOUT_SECONDS,
        )
        elapsed = monotonic() - start
        return response, elapsed
    except httpx.RequestError as exc:
        logger.warning(f"Request error during scan: {exc!r}")
        return None, monotonic() - start


def _make_client() -> httpx.AsyncClient:
    transport = httpx.AsyncHTTPTransport(retries=settings.HTTP_MAX_RETRIES)
    return httpx.AsyncClient(transport=transport, follow_redirects=True)


async def check_sql_injection(client: httpx.AsyncClient, base_ctx: RequestContext) -> List[Finding]:
    findings: List[Finding] = []
    if not base_ctx.json:
        return findings
    for field in list(base_ctx.json.keys()):
        for payload in SQLI_PAYLOADS:
            mutated = dict(base_ctx.json)
            mutated[field] = f"{mutated[field]}{payload}"
            ctx = RequestContext(
                url=base_ctx.url,
                method=base_ctx.method,
                headers=base_ctx.headers,
                json=mutated,
            )
            resp, elapsed = await _send_request(client, ctx)
            if not resp:
                continue
            body = resp.text.lower()
            if any(err in body for err in ["sql syntax", "sqlstate", "odbc", "database error"]):
                findings.append(
                    Finding(
                        name="SQL Injection",
                        severity="High",
                        cwe_id="CWE-89",
                        evidence="Database error message detected in response body.",
                        request={"body": mutated, "field": field},
                        response_snippet=resp.text[:400],
                        meta={"status": resp.status_code, "response_time": elapsed},
                    )
                )
    return findings


async def check_xss_reflection(client: httpx.AsyncClient, base_ctx: RequestContext) -> List[Finding]:
    findings: List[Finding] = []
    if not base_ctx.json:
        return findings
    for field in list(base_ctx.json.keys()):
        for payload in XSS_PAYLOADS:
            mutated = dict(base_ctx.json)
            mutated[field] = payload
            ctx = RequestContext(
                url=base_ctx.url,
                method=base_ctx.method,
                headers=base_ctx.headers,
                json=mutated,
            )
            resp, elapsed = await _send_request(client, ctx)
            if not resp:
                continue
            if payload in resp.text:
                findings.append(
                    Finding(
                        name="Reflected XSS",
                        severity="High",
                        cwe_id="CWE-79",
                        evidence=f"Payload reflected in response for field '{field}'.",
                        request={"body": mutated, "field": field},
                        response_snippet=resp.text[:400],
                        meta={"status": resp.status_code, "response_time": elapsed},
                    )
                )
    return findings


async def check_open_redirect(client: httpx.AsyncClient, base_ctx: RequestContext) -> List[Finding]:
    findings: List[Finding] = []
    if not base_ctx.json:
        return findings
    for field in list(base_ctx.json.keys()):
        for payload in OPEN_REDIRECT_PAYLOADS:
            mutated = dict(base_ctx.json)
            mutated[field] = payload
            ctx = RequestContext(
                url=base_ctx.url,
                method=base_ctx.method,
                headers=base_ctx.headers,
                json=mutated,
            )
            resp, elapsed = await _send_request(client, ctx)
            if not resp:
                continue
            if resp.is_redirect:
                location = resp.headers.get("location", "")
                findings.append(
                    Finding(
                        name="Open Redirect",
                        severity="Medium",
                        cwe_id="CWE-601",
                        evidence=f"Redirection to {location} using user-controllable parameter.",
                        request={"body": mutated, "field": field},
                        response_snippet=str(resp.headers)[:400],
                        meta={"status": resp.status_code, "response_time": elapsed},
                    )
                )
    return findings


async def check_idor_pattern(client: httpx.AsyncClient, base_ctx: RequestContext) -> List[Finding]:
    findings: List[Finding] = []
    if not base_ctx.json:
        return findings
    for field, value in list(base_ctx.json.items()):
        if not isinstance(value, int):
            continue
        for offset in IDOR_NUMERIC_OFFSETS:
            mutated_value = value + offset
            mutated = dict(base_ctx.json)
            mutated[field] = mutated_value
            ctx = RequestContext(
                url=base_ctx.url,
                method=base_ctx.method,
                headers=base_ctx.headers,
                json=mutated,
            )
            resp, elapsed = await _send_request(client, ctx)
            if not resp:
                continue
            if resp.status_code == 200:
                findings.append(
                    Finding(
                        name="Potential IDOR",
                        severity="Medium",
                        cwe_id="CWE-639",
                        evidence=f"Access with manipulated ID {mutated_value} returned 200.",
                        request={"body": mutated, "field": field},
                        response_snippet=resp.text[:400],
                        meta={"status": resp.status_code, "response_time": elapsed},
                    )
                )
    return findings


async def check_security_headers(client: httpx.AsyncClient, base_ctx: RequestContext) -> List[Finding]:
    findings: List[Finding] = []
    resp, elapsed = await _send_request(client, base_ctx)
    if not resp:
        return findings
    required_headers = [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "Strict-Transport-Security",
        "X-Frame-Options",
    ]
    missing = [h for h in required_headers if h not in resp.headers]
    if missing:
        findings.append(
            Finding(
                name="Missing Security Headers",
                severity="Low",
                cwe_id="CWE-693",
                evidence=f"Missing headers: {', '.join(missing)}",
                request={"headers": base_ctx.headers},
                response_snippet=str(resp.headers)[:400],
                meta={"status": resp.status_code, "response_time": elapsed},
            )
        )
    return findings


async def check_cors_misconfiguration(client: httpx.AsyncClient, base_ctx: RequestContext) -> List[Finding]:
    findings: List[Finding] = []
    headers = dict(base_ctx.headers)
    headers["Origin"] = "https://evil.example"
    ctx = RequestContext(
        url=base_ctx.url,
        method="OPTIONS",
        headers=headers,
        json=None,
    )
    resp, elapsed = await _send_request(client, ctx)
    if not resp:
        return findings
    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    if acao == "*" or acao == headers["Origin"]:
        findings.append(
            Finding(
                name="CORS Misconfiguration",
                severity="Medium",
                cwe_id="CWE-942",
                evidence=f"Access-Control-Allow-Origin set to {acao}",
                request={"headers": headers},
                response_snippet=str(resp.headers)[:400],
                meta={"status": resp.status_code, "response_time": elapsed},
            )
        )
    return findings


async def check_rate_limit_and_timing(client: httpx.AsyncClient, base_ctx: RequestContext) -> List[Finding]:
    findings: List[Finding] = []
    tasks = [asyncio.create_task(_send_request(client, base_ctx)) for _ in range(5)]
    responses = await asyncio.gather(*tasks)

    status_codes = [r.status_code for r, _ in responses if r is not None]
    times = [t for _, t in responses]
    if not status_codes:
        return findings

    if any(code in (429, 503) for code in status_codes):
        findings.append(
            Finding(
                name="Rate Limiting Detected",
                severity="Info",
                cwe_id="CWE-770",
                evidence="Received 429/503 when sending a burst of requests.",
                request={"count": len(status_codes)},
                response_snippet=str(status_codes),
                meta={"response_times": times},
            )
        )

    if times:
        avg = sum(times) / len(times)
        slow = [t for t in times if t > avg * 2 and t > 2.0]
        if slow:
            findings.append(
                Finding(
                    name="Response Time Anomaly",
                    severity="Low",
                    cwe_id="CWE-400",
                    evidence="Some responses significantly slower than average.",
                    request={"count": len(times)},
                    response_snippet=str(times),
                    meta={"average": avg, "slow": slow},
                )
            )

    return findings


async def run_scan(scan: Scan, auth_token: str | None = None) -> List[Finding]:
    headers: Dict[str, str] = {}
    if scan.headers:
        headers.update({k: str(v) for k, v in scan.headers.items()})
    if auth_token:
        headers.setdefault("Authorization", f"Bearer {auth_token}")

    base_ctx = RequestContext(
        url=scan.target_url,
        method=scan.method.upper(),
        headers=headers,
        json=scan.body,
    )

    async with _make_client() as client:
        tasks = [
            check_sql_injection(client, base_ctx),
            check_xss_reflection(client, base_ctx),
            check_open_redirect(client, base_ctx),
            check_idor_pattern(client, base_ctx),
            check_security_headers(client, base_ctx),
            check_cors_misconfiguration(client, base_ctx),
            check_rate_limit_and_timing(client, base_ctx),
        ]
        results = await asyncio.gather(*tasks)

    findings: List[Finding] = []
    for group in results:
        for f in group:
            f.risk_score = compute_risk_score(f)
            f.fix_suggestion = get_fix_suggestion(f)
            findings.append(f)
    return findings

