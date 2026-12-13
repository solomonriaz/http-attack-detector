"""A small hand-written signature list, the kind of rule a basic WAF starts
with. It is the baseline the model has to beat."""

import re

SIGNATURES = {
    "sql": r"(\bunion\b.+\bselect\b|\bselect\b.+\bfrom\b|\bdrop\s+table\b|\binsert\s+into\b|"
           r"'\s*(or|and)\s+'?\d|--\s*$|;\s*(drop|delete|update|shutdown)\b|\bwaitfor\s+delay\b)",
    "xss": r"(<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*img[^>]+src|alert\s*\()",
    "traversal": r"(\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini)",
    "command": r"(;\s*(ls|cat|rm|wget|curl|id|uname)\b|\|\s*(ls|cat|id)\b|`[^`]+`|\$\()",
    "include": r"(https?://[^/\s]+/.*\.(txt|php)\?|php://|file://)",
    "crlf": r"(%0d|%0a|\r\n)(set-cookie|location)",
}
PATTERN = re.compile("|".join(f"(?P<{k}>{v})" for k, v in SIGNATURES.items()), re.IGNORECASE)


def matches(payload: str) -> list[str]:
    return sorted({k for m in PATTERN.finditer(payload) for k, v in m.groupdict().items() if v})
