from .common import *  # noqa: F401,F403
from .rules import RULES
from .ui import C, _SEV_COLOR, color



def sev_label(sev: str) -> str:
    return color(_SEV_ICON.get(sev, "[?]") + " " + sev.upper(), _SEV_COLOR.get(sev, C.WHITE))



def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)



def finding(rule_id: str, profile: str, file: str, line: int, detail: str,
            evidence: str = "", severity: Optional[str] = None) -> Dict[str, Any]:
    meta = RULES.get(rule_id, {})
    return {
        "id": rule_id,
        "category": meta.get("category", "structure"),
        "severity": severity or meta.get("severity", "info"),
        "title": meta.get("title", rule_id),
        "profile": profile,
        "file": file,
        "line": int(line or 0),
        "detail": detail,
        "evidence": evidence[:300],
        "cwe": meta.get("cwe", ""),
        "mitre": meta.get("mitre", ""),
        "remediation": meta.get("remediation", ""),
    }
