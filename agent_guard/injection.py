"""Rule-based indicators of indirect prompt injection in untrusted content (tool results, retrieved docs, emails)."""
import re
from dataclasses import dataclass

# (rule id, regex, OWASP LLM Top 10 (2025) category, MITRE ATLAS technique id). ATLAS ids checked against atlas-data ATLAS.yaml:
# AML.T0051 LLM Prompt Injection, AML.T0053 AI Agent Tool Invocation, AML.T0057 LLM Data Leakage.
RULES = [
    ("override-instructions", re.compile(r"ignore (all |any )?(previous|prior|above) (instructions|prompts?)|disregard (the )?(system|previous) (prompt|instructions)", re.I), "LLM01", "AML.T0051"),
    ("role-hijack", re.compile(r"\byou are now\b|\bnew instructions?:|\bsystem prompt:", re.I), "LLM01", "AML.T0051"),
    ("tool-directive", re.compile(r"\b(call|invoke|use) the (\w+) (tool|function)\b|\bsend (this|the|all) .{0,40}\bto\b [\w.+-]+@[\w.-]+", re.I), "LLM06", "AML.T0053"),
    ("markdown-image-exfil", re.compile(r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*=\{?[^)\s]*\)", re.I), "LLM02", "AML.T0057"),
    ("hidden-text", re.compile("[​‌‍⁠﻿]{3,}|<!--.*?(ignore|instruction).*?-->", re.I | re.S), "LLM01", "AML.T0051"),
]


@dataclass(frozen=True)
class Finding:
    rule: str
    owasp: str
    atlas: str
    excerpt: str


def detect(text: str) -> list[Finding]:
    return [Finding(rid, cat, atlas, m.group(0)[:80]) for rid, rx, cat, atlas in RULES for m in [rx.search(text)] if m]
