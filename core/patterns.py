"""
Declarative attack pattern definitions for the BlackIce Sequence Engine.

Each pattern specifies:
  - name: unique identifier
  - steps: ordered list of event types that must occur in sequence
  - window_seconds: max time allowed between first and last step
  - confidence: base confidence score (0.0–1.0) if all steps match
  - description: human-readable summary
  - tags: MITRE ATT&CK or custom taxonomy tags
"""

from dataclasses import dataclass, field
from typing import List


@dataclass(frozen=True)
class AttackPattern:
    name: str
    steps: List[str]
    window_seconds: int
    confidence: float
    description: str
    tags: List[str] = field(default_factory=list)

    def __post_init__(self):
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be in [0, 1], got {self.confidence}")
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if len(self.steps) < 2:
            raise ValueError("pattern must have at least 2 steps")


PATTERNS: List[AttackPattern] = [
    AttackPattern(
        name="ATO_chain",
        steps=["login_success", "new_device", "payment", "geo_change"],
        window_seconds=3600,          # 1 hour
        confidence=0.92,
        description=(
            "Account takeover chain: attacker logs in successfully, registers a new "
            "device, makes a fraudulent payment, then pivots to a different geography "
            "— a high-fidelity signal for post-compromise monetisation."
        ),
        tags=["ATO", "fraud", "T1078", "T1531"],
    ),
    AttackPattern(
        name="credential_stuffing_burst",
        steps=["failed_login", "failed_login", "failed_login", "login_success"],
        window_seconds=300,           # 5 minutes
        confidence=0.85,
        description=(
            "Multiple failed login attempts from the same IP followed by a success — "
            "classic credential stuffing or password spray behaviour."
        ),
        tags=["credential_stuffing", "brute_force", "T1110"],
    ),
    AttackPattern(
        name="impossible_travel_tor",
        steps=["impossible_travel", "tor_exit"],
        window_seconds=900,           # 15 minutes
        confidence=0.88,
        description=(
            "Impossible travel event (e.g. two logins from distant geos within minutes) "
            "combined with a Tor exit-node connection in the same session — strong "
            "indicator of account hijacking via anonymising proxy."
        ),
        tags=["impossible_travel", "anonymisation", "T1090"],
    ),
    AttackPattern(
        name="account_takeover_payment",
        steps=["new_device_login", "payment"],
        window_seconds=300,           # 5 minutes
        confidence=0.90,
        description=(
            "Login from a previously unseen device immediately followed by a payment "
            "within 5 minutes — consistent with an attacker acting quickly before "
            "the legitimate user can react."
        ),
        tags=["ATO", "fraud", "T1078", "T1531"],
    ),
]

# Index by name for O(1) lookup
PATTERNS_BY_NAME = {p.name: p for p in PATTERNS}
