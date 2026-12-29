"""Offline-Demo mit erfundenen Testwerten und zwei Rollen."""

import json

from src.audit_logger import AccessLevel, AuditLogger, User
from src.pii_redactor import PIIRedactor


def run_demo():
    text = "Kontakt demo@example.invalid, IP 192.0.2.7"
    result = PIIRedactor().redact(text)
    logger = AuditLogger(require_reason=True)
    for match in result.matches:
        logger.register_pii(match.placeholder, match.text, match.pii_type.value)

    views = {}
    for level in (AccessLevel.PUBLIC, AccessLevel.INTERNAL):
        user = User(f"demo-{level.name}", "Testkonto", level)
        view, entries = logger.batch_demask(
            result.redacted_text, user, reason="Rollentest"
        )
        views[level.name] = {
            "text": view,
            "actions": [entry.action for entry in entries],
        }

    return {"masked": result.redacted_text, "views": views}


if __name__ == "__main__":
    print(json.dumps(run_demo(), ensure_ascii=False, indent=2))
