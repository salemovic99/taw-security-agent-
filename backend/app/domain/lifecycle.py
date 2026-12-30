"""Permitted status changes of findings and remediation tasks, and who may make them."""

# Changes people make directly. Others happen only through tasks, exceptions or detection.
FINDING_CHANGES: dict[str, dict[str, str]] = {
    "new": {"in_review": "findings:triage", "false_positive": "findings:validate"},
    "in_review": {"confirmed": "findings:validate", "false_positive": "findings:validate"},
    "confirmed": {"remediation_planned": "findings:triage", "false_positive": "findings:validate"},
    "remediation_planned": {"in_progress": "findings:triage"},
    "in_progress": {"awaiting_validation": "findings:triage"},
    "awaiting_validation": {"resolved": "findings:validate", "in_progress": "findings:triage"},
    "resolved": {"reopened": "findings:triage"},
    "false_positive": {"reopened": "findings:triage"},
    # Ends only when the exception expires or is revoked.
    "risk_accepted": {},
    "reopened": {"in_review": "findings:triage"},
}
NEEDS_REASON = frozenset({"false_positive", "resolved", "reopened"})
CLOSED = ("resolved", "false_positive")
# Problems that somebody has confirmed and that are not solved yet.
CAN_BE_ACCEPTED = frozenset({"confirmed", "remediation_planned", "in_progress", "awaiting_validation"})
CAN_BE_REMEDIATED = frozenset({"confirmed", "remediation_planned", "in_progress"})

TASK_CHANGES: dict[str, dict[str, str]] = {
    "open": {"in_progress": "remediation:work", "cancelled": "remediation:manage"},
    "in_progress": {"completed": "remediation:work", "cancelled": "remediation:manage"},
    "completed": {"verified": "remediation:verify", "in_progress": "remediation:verify"},
    "verified": {},
    "cancelled": {},
}
UNFINISHED_TASKS = ("open", "in_progress", "completed")
