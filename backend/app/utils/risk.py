from app.models.scan import Finding


SEVERITY_BASE_SCORES = {
    "Info": 10,
    "Low": 25,
    "Medium": 50,
    "High": 75,
    "Critical": 90,
}


FIX_SUGGESTIONS = {
    "SQL Injection": (
        "Use parameterized queries/ORM, avoid string concatenation for SQL, "
        "and enforce strict input validation and least-privilege DB accounts."
    ),
    "Reflected XSS": (
        "HTML-encode all untrusted output, use a strict Content-Security-Policy, "
        "and avoid directly reflecting user input in responses."
    ),
    "Open Redirect": (
        "Avoid using user-controlled URLs for redirects. Use an allowlist of "
        "trusted targets or map identifiers to server-side URLs."
    ),
    "Potential IDOR": (
        "Enforce authorization checks on every resource access. Never rely only "
        "on object IDs; verify ownership/permissions on the server."
    ),
    "Missing Security Headers": (
        "Add standard security headers such as Content-Security-Policy, "
        "Strict-Transport-Security, X-Frame-Options, and X-Content-Type-Options."
    ),
    "CORS Misconfiguration": (
        "Avoid wildcard CORS on sensitive APIs. Restrict Access-Control-Allow-Origin "
        "to trusted domains and limit allowed methods/headers."
    ),
    "Rate Limiting Detected": (
        "Ensure rate limiting is tuned appropriately and document expected limits "
        "for API consumers."
    ),
    "Response Time Anomaly": (
        "Investigate slow endpoints, optimize expensive operations, and consider "
        "timeouts, caching, or queueing for heavy work."
    ),
}


def compute_risk_score(finding: Finding) -> int:
    base = SEVERITY_BASE_SCORES.get(finding.severity, 0)
    bonus = 0

    if finding.cwe_id in {"CWE-89", "CWE-79", "CWE-639", "CWE-601"}:
        bonus += 5

    meta = finding.meta or {}
    response_time = meta.get("response_time") or meta.get("average")
    if isinstance(response_time, (int, float)) and response_time > 2.0:
        bonus += 5

    score = min(base + bonus, 100)
    return int(score)


def get_fix_suggestion(finding: Finding) -> str:
    return FIX_SUGGESTIONS.get(
        finding.name,
        "Review this behavior in the application context and apply secure coding "
        "practices and proper validation/authorization checks.",
    )

