"""Helpers for working with Sigma ATT&CK tags."""

import re

_TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

# Values are ATT&CK tactic shortnames, which is what a Navigator layer's
# "tactic" field expects. ATT&CK v19 retired Defense Evasion: Stealth kept
# TA0005 and Defense Impairment is the new TA0112, so a rule still carrying
# the retired tag maps to Stealth, the tactic that inherited the ID.
_TACTIC_ALIASES = {
    "reconnaissance": "reconnaissance",
    "resource-development": "resource-development",
    "resource_development": "resource-development",
    "initial-access": "initial-access",
    "initial_access": "initial-access",
    "execution": "execution",
    "persistence": "persistence",
    "privilege-escalation": "privilege-escalation",
    "privilege_escalation": "privilege-escalation",
    "stealth": "stealth",
    "defense-impairment": "defense-impairment",
    "defense_impairment": "defense-impairment",
    "defense-evasion": "stealth",
    "defense_evasion": "stealth",
    "credential-access": "credential-access",
    "credential_access": "credential-access",
    "discovery": "discovery",
    "lateral-movement": "lateral-movement",
    "lateral_movement": "lateral-movement",
    "collection": "collection",
    "command-and-control": "command-and-control",
    "command_and_control": "command-and-control",
    "exfiltration": "exfiltration",
    "impact": "impact",
}

# Enterprise ATT&CK's own column order, which the Zircolite Viewer's matrix and
# timeline lanes follow. Stealth and Defense Impairment stand where v19 put
# them, in the place Defense Evasion held.
TACTIC_ORDER = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "stealth",
    "defense-impairment",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)


TACTIC_LABELS: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "stealth": "Stealth",
    "defense-impairment": "Defense Impairment",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def extract_attack_techniques(tags: list) -> list:
    """Extract ATT&CK technique IDs from Sigma tags."""
    seen: dict = {}
    for tag in (tags or []):
        match = _TECHNIQUE_RE.match(str(tag))
        if match:
            seen[match.group(1).upper()] = None
    return list(seen)


def extract_attack_tactics(tags: list) -> list:
    """Extract Navigator tactic IDs from Sigma tags."""
    seen: dict = {}
    for tag in (tags or []):
        lowered = str(tag).lower()
        if not lowered.startswith("attack."):
            continue
        tactic = _TACTIC_ALIASES.get(lowered[7:])
        if tactic:
            seen[tactic] = None
    return list(seen)
