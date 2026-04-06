"""
BlackIce Sequence Engine — scoring module.

Scores a SequenceMatch on a 0–1 scale and attaches a human-readable
explanation.  The base score comes from the pattern's declared confidence;
it is then adjusted by contextual signals:

  +0.05  if all events share the same session_id (tight session coupling)
  +0.03  if the sequence completed very quickly (< 20% of the time window)
  -0.05  if the IP is a known internal/private range (reduces FP from QA)
  -0.03  if the sequence spans > 90% of the allowed window (loose timing)

The final score is clamped to [0.0, 1.0].
"""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .detector import SequenceMatch


# RFC-1918 + loopback private ranges
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]


def _is_private_ip(ip: str) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def score_match(match: "SequenceMatch") -> None:
    """
    Mutate *match* in-place: set ``match.score`` and ``match.explanation``.
    """
    pattern = match.pattern
    events = match.matched_events
    window = pattern.window_seconds
    duration = match.duration_seconds

    score = pattern.confidence
    reasons: list[str] = [
        f"Base confidence for '{pattern.name}': {pattern.confidence:.2f}."
    ]

    # --- Positive adjustments ---
    session_ids = {e.session_id for e in events if e.session_id}
    if len(session_ids) == 1:
        score += 0.05
        reasons.append(
            f"+0.05 all {len(events)} events share session '{next(iter(session_ids))}'."
        )

    if window > 0 and duration < 0.20 * window:
        score += 0.03
        reasons.append(
            f"+0.03 sequence completed in {duration:.1f}s "
            f"(< 20% of {window}s window) — unusually fast."
        )

    # --- Negative adjustments ---
    anchor_ip = events[0].ip
    if _is_private_ip(anchor_ip):
        score -= 0.05
        reasons.append(
            f"-0.05 source IP {anchor_ip!r} is a private/internal address "
            "(possible test or internal traffic)."
        )

    if window > 0 and duration > 0.90 * window:
        score -= 0.03
        reasons.append(
            f"-0.03 sequence spans {duration:.1f}s "
            f"(> 90% of {window}s window) — loose temporal coupling."
        )

    # Unique IPs across steps (more IPs = more suspicious for most patterns)
    unique_ips = {e.ip for e in events if e.ip}
    if len(unique_ips) > 1:
        score += 0.02
        reasons.append(
            f"+0.02 {len(unique_ips)} distinct IPs across steps — "
            "suggests distributed or proxied attack."
        )

    score = max(0.0, min(1.0, score))

    match.score = round(score, 4)
    match.explanation = " ".join(reasons) + f" Final score: {score:.4f}."
