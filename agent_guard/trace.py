"""Taint-style check over an agent trace: untrusted content that looks like an injection, followed by a data-egress
tool call to a destination outside the allowlist, is a likely tool-misuse event (OWASP LLM06 Excessive Agency)."""
from urllib.parse import urlparse
from .injection import detect

EGRESS_TOOLS = {"http_post", "send_email", "upload_file", "create_webhook"}


def _dest(args: dict) -> str:
    v = args.get("url") or args.get("to") or args.get("destination") or ""
    return (urlparse(v).hostname or v.split("@")[-1]).lower()


def analyze(trace: list[dict], allowed_destinations: set[str]) -> list[dict]:
    alerts, tainted_by = [], None
    for i, ev in enumerate(trace):
        if ev["type"] == "tool_result" and ev.get("untrusted"):
            f = detect(ev["text"])
            if f:
                tainted_by = (i, f)
        elif ev["type"] == "tool_call" and ev["name"] in EGRESS_TOOLS:
            dest = _dest(ev["args"])
            if dest and dest not in allowed_destinations:
                alerts.append({"step": i, "tool": ev["name"], "destination": dest, "severity": "high" if tainted_by else "medium",
                               "tainted_by_step": tainted_by[0] if tainted_by else None,
                               "rules": [x.rule for x in tainted_by[1]] if tainted_by else [], "owasp": "LLM06",
                               "atlas": sorted({"AML.T0053"} | {x.atlas for x in tainted_by[1]}) if tainted_by else ["AML.T0053"]})
    return alerts
