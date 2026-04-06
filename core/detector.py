"""
BlackIce Sequence Engine — core detection logic.

The detector ingests a stream of security events and matches them against
declarative attack patterns defined in core/patterns.py.

Event schema (dict):
    {
        "event_id":   str,          # unique identifier
        "event_type": str,          # e.g. "login_success", "new_device"
        "user_id":    str,          # account being acted on
        "session_id": str,          # optional — groups events into a session
        "ip":         str,          # source IP address
        "timestamp":  float,        # Unix epoch (seconds)
        "metadata":   dict,         # arbitrary extra fields
    }

A SequenceMatch is returned for every pattern whose ordered steps are
satisfied within the declared time window.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence

from .patterns import PATTERNS, AttackPattern, PATTERNS_BY_NAME


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Event:
    event_id: str
    event_type: str
    user_id: str
    timestamp: float
    session_id: str = ""
    ip: str = ""
    metadata: Dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        return cls(
            event_id=d["event_id"],
            event_type=d["event_type"],
            user_id=d["user_id"],
            timestamp=float(d["timestamp"]),
            session_id=d.get("session_id", ""),
            ip=d.get("ip", ""),
            metadata=d.get("metadata", {}),
        )


@dataclass
class SequenceMatch:
    pattern: AttackPattern
    user_id: str
    matched_events: List[Event]
    score: float = 0.0
    explanation: str = ""

    @property
    def start_ts(self) -> float:
        return self.matched_events[0].timestamp

    @property
    def end_ts(self) -> float:
        return self.matched_events[-1].timestamp

    @property
    def duration_seconds(self) -> float:
        return self.end_ts - self.start_ts

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern.name,
            "user_id": self.user_id,
            "score": round(self.score, 4),
            "explanation": self.explanation,
            "duration_seconds": round(self.duration_seconds, 2),
            "matched_event_ids": [e.event_id for e in self.matched_events],
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
        }


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------

class SequenceDetector:
    """
    Detects multi-step attack chains in a list of security events.

    Usage::

        detector = SequenceDetector()
        matches = detector.detect(events)
        for m in matches:
            print(m.to_dict())

    By default all patterns defined in core/patterns.py are active.
    Pass ``patterns=`` to restrict detection to a subset.
    """

    def __init__(
        self,
        patterns: Optional[List[AttackPattern]] = None,
        # Optionally restrict to events from the same IP for IP-scoped patterns
        require_same_ip_for: Optional[List[str]] = None,
    ):
        self._patterns = patterns if patterns is not None else list(PATTERNS)
        self._same_ip_patterns: set = set(require_same_ip_for or ["credential_stuffing_burst"])

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(self, events: Sequence[dict | Event]) -> List[SequenceMatch]:
        """
        Run all patterns against *events*.

        Parameters
        ----------
        events:
            Iterable of event dicts or Event objects.  Need not be sorted.

        Returns
        -------
        List of SequenceMatch, one per (pattern, user_id, matched chain).
        """
        normalised = [e if isinstance(e, Event) else Event.from_dict(e) for e in events]
        # Sort globally by timestamp then group by user
        normalised.sort(key=lambda e: e.timestamp)
        by_user: Dict[str, List[Event]] = {}
        for ev in normalised:
            by_user.setdefault(ev.user_id, []).append(ev)

        matches: List[SequenceMatch] = []
        for user_id, user_events in by_user.items():
            for pattern in self._patterns:
                for match in self._match_pattern(pattern, user_id, user_events):
                    matches.append(match)

        return matches

    def detect_pattern(self, pattern_name: str, events: Sequence[dict | Event]) -> List[SequenceMatch]:
        """Detect a single named pattern."""
        pattern = PATTERNS_BY_NAME.get(pattern_name)
        if pattern is None:
            raise ValueError(f"Unknown pattern: {pattern_name!r}")
        normalised = [e if isinstance(e, Event) else Event.from_dict(e) for e in events]
        normalised.sort(key=lambda e: e.timestamp)
        by_user: Dict[str, List[Event]] = {}
        for ev in normalised:
            by_user.setdefault(ev.user_id, []).append(ev)

        matches = []
        for user_id, user_events in by_user.items():
            for match in self._match_pattern(pattern, user_id, user_events):
                matches.append(match)
        return matches

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _match_pattern(
        self,
        pattern: AttackPattern,
        user_id: str,
        events: List[Event],
    ) -> Iterator[SequenceMatch]:
        """
        Yield all non-overlapping ordered sub-sequences of *events* that
        satisfy *pattern*.

        Algorithm:
          - Walk the event list looking for the first step.
          - From each candidate first-step, greedily consume subsequent steps
            that (a) match the next required type and (b) fall within the
            remaining window.
          - If the full sequence is found, yield a match and continue from
            the event *after* the last matched event to avoid duplicates.
        """
        steps = pattern.steps
        n_steps = len(steps)
        window = pattern.window_seconds
        same_ip_required = pattern.name in self._same_ip_patterns

        i = 0
        while i < len(events):
            # Find anchor (first step)
            if events[i].event_type != steps[0]:
                i += 1
                continue

            anchor = events[i]
            chain: List[Event] = [anchor]
            step_idx = 1
            j = i + 1

            while step_idx < n_steps and j < len(events):
                candidate = events[j]

                # Time window check
                if candidate.timestamp - anchor.timestamp > window:
                    break

                if candidate.event_type == steps[step_idx]:
                    # IP constraint for patterns like credential_stuffing_burst
                    if same_ip_required and candidate.ip != anchor.ip:
                        j += 1
                        continue
                    chain.append(candidate)
                    step_idx += 1

                j += 1

            if step_idx == n_steps:
                # Full sequence matched — score it and emit
                from .scorer import score_match  # avoid circular at module level
                match = SequenceMatch(
                    pattern=pattern,
                    user_id=user_id,
                    matched_events=chain,
                )
                score_match(match)
                yield match
                # Advance past all consumed events
                i = events.index(chain[-1]) + 1
            else:
                i += 1
