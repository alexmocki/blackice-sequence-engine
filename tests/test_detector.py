"""
Unit tests for the BlackIce Sequence Engine.

Covers all four built-in patterns plus edge cases (out-of-window events,
wrong-IP isolation, partial sequences, and scoring adjustments).
"""

import sys
import os
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.detector import SequenceDetector, Event, SequenceMatch
from core.patterns import PATTERNS, PATTERNS_BY_NAME, AttackPattern
from core.scorer import score_match


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

BASE_TS = 1_700_000_000.0  # fixed epoch for reproducibility


def make_event(event_type, user_id="u1", offset=0, ip="1.2.3.4",
               session_id="sess1", event_id=None, **metadata):
    eid = event_id or f"{event_type}_{offset}"
    return {
        "event_id": eid,
        "event_type": event_type,
        "user_id": user_id,
        "timestamp": BASE_TS + offset,
        "ip": ip,
        "session_id": session_id,
        "metadata": metadata,
    }


# ---------------------------------------------------------------------------
# Pattern: ATO_chain
# ---------------------------------------------------------------------------

class TestATOChain(unittest.TestCase):

    def _events(self, offsets=(0, 60, 120, 180), user="u1"):
        types = ["login_success", "new_device", "payment", "geo_change"]
        return [make_event(t, user_id=user, offset=o) for t, o in zip(types, offsets)]

    def test_basic_match(self):
        detector = SequenceDetector()
        matches = detector.detect_pattern("ATO_chain", self._events())
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].pattern.name, "ATO_chain")
        self.assertEqual(len(matches[0].matched_events), 4)

    def test_out_of_window(self):
        # geo_change happens 2 hours after login — outside the 1-hour window
        events = self._events(offsets=(0, 60, 120, 7300))
        detector = SequenceDetector()
        matches = detector.detect_pattern("ATO_chain", events)
        self.assertEqual(len(matches), 0)

    def test_wrong_order_no_match(self):
        # Reversed: geo_change before payment
        events = [
            make_event("login_success", offset=0),
            make_event("new_device", offset=30),
            make_event("geo_change", offset=60),   # wrong order
            make_event("payment", offset=90),
        ]
        detector = SequenceDetector()
        matches = detector.detect_pattern("ATO_chain", events)
        self.assertEqual(len(matches), 0)

    def test_score_is_bounded(self):
        detector = SequenceDetector()
        matches = detector.detect_pattern("ATO_chain", self._events())
        self.assertGreaterEqual(matches[0].score, 0.0)
        self.assertLessEqual(matches[0].score, 1.0)

    def test_multiple_users_independent(self):
        events = self._events(user="alice") + self._events(user="bob")
        detector = SequenceDetector()
        matches = detector.detect_pattern("ATO_chain", events)
        users = {m.user_id for m in matches}
        self.assertEqual(users, {"alice", "bob"})

    def test_extra_events_between_steps(self):
        # Noise events interspersed — should still match
        events = [
            make_event("login_success", offset=0),
            make_event("page_view", offset=10),
            make_event("new_device", offset=20),
            make_event("profile_update", offset=30),
            make_event("payment", offset=40),
            make_event("geo_change", offset=50),
        ]
        detector = SequenceDetector()
        matches = detector.detect_pattern("ATO_chain", events)
        self.assertEqual(len(matches), 1)


# ---------------------------------------------------------------------------
# Pattern: credential_stuffing_burst
# ---------------------------------------------------------------------------

class TestCredentialStuffingBurst(unittest.TestCase):

    def _events(self, ip="5.5.5.5", fail_offsets=(0, 30, 60), success_offset=90):
        evs = [make_event("failed_login", ip=ip, offset=o, session_id="s2")
               for o in fail_offsets]
        evs.append(make_event("login_success", ip=ip, offset=success_offset, session_id="s2"))
        return evs

    def test_basic_match(self):
        detector = SequenceDetector()
        matches = detector.detect_pattern("credential_stuffing_burst", self._events())
        self.assertEqual(len(matches), 1)

    def test_different_ip_no_match(self):
        # Failures from one IP, success from another — should NOT match
        evs = [make_event("failed_login", ip="1.1.1.1", offset=o, session_id="s2")
               for o in (0, 30, 60)]
        evs.append(make_event("login_success", ip="2.2.2.2", offset=90, session_id="s2"))
        detector = SequenceDetector()
        matches = detector.detect_pattern("credential_stuffing_burst", evs)
        self.assertEqual(len(matches), 0)

    def test_out_of_window(self):
        # Success comes 10 minutes after first failure (window is 5 min)
        evs = self._events(fail_offsets=(0, 30, 60), success_offset=610)
        detector = SequenceDetector()
        matches = detector.detect_pattern("credential_stuffing_burst", evs)
        self.assertEqual(len(matches), 0)

    def test_only_two_failures_no_match(self):
        evs = [
            make_event("failed_login", ip="1.1.1.1", offset=0),
            make_event("failed_login", ip="1.1.1.1", offset=30),
            make_event("login_success", ip="1.1.1.1", offset=60),
        ]
        detector = SequenceDetector()
        matches = detector.detect_pattern("credential_stuffing_burst", evs)
        # Pattern requires 3 failed_login steps before success
        self.assertEqual(len(matches), 0)


# ---------------------------------------------------------------------------
# Pattern: impossible_travel_tor
# ---------------------------------------------------------------------------

class TestImpossibleTravelTor(unittest.TestCase):

    def _events(self, travel_offset=0, tor_offset=60):
        return [
            make_event("impossible_travel", offset=travel_offset, session_id="s3"),
            make_event("tor_exit", offset=tor_offset, session_id="s3"),
        ]

    def test_basic_match(self):
        detector = SequenceDetector()
        matches = detector.detect_pattern("impossible_travel_tor", self._events())
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].pattern.name, "impossible_travel_tor")

    def test_out_of_window(self):
        # tor_exit comes 20 minutes after impossible_travel (window is 15 min)
        matches = SequenceDetector().detect_pattern(
            "impossible_travel_tor", self._events(tor_offset=1200)
        )
        self.assertEqual(len(matches), 0)

    def test_reversed_order_no_match(self):
        events = [
            make_event("tor_exit", offset=0, session_id="s3"),
            make_event("impossible_travel", offset=30, session_id="s3"),
        ]
        matches = SequenceDetector().detect_pattern("impossible_travel_tor", events)
        self.assertEqual(len(matches), 0)


# ---------------------------------------------------------------------------
# Pattern: account_takeover_payment
# ---------------------------------------------------------------------------

class TestAccountTakeoverPayment(unittest.TestCase):

    def _events(self, login_offset=0, payment_offset=120):
        return [
            make_event("new_device_login", offset=login_offset, session_id="s4"),
            make_event("payment", offset=payment_offset, session_id="s4"),
        ]

    def test_basic_match(self):
        matches = SequenceDetector().detect_pattern(
            "account_takeover_payment", self._events()
        )
        self.assertEqual(len(matches), 1)

    def test_out_of_window(self):
        # Payment 6 minutes after login (window is 5 min)
        matches = SequenceDetector().detect_pattern(
            "account_takeover_payment", self._events(payment_offset=361)
        )
        self.assertEqual(len(matches), 0)

    def test_payment_before_login_no_match(self):
        events = [
            make_event("payment", offset=0, session_id="s4"),
            make_event("new_device_login", offset=30, session_id="s4"),
        ]
        matches = SequenceDetector().detect_pattern("account_takeover_payment", events)
        self.assertEqual(len(matches), 0)

    def test_very_fast_sequence_score_boost(self):
        # Completing in < 20% of 300s window → score boost
        matches = SequenceDetector().detect_pattern(
            "account_takeover_payment", self._events(payment_offset=30)
        )
        self.assertGreater(matches[0].score, PATTERNS_BY_NAME["account_takeover_payment"].confidence)


# ---------------------------------------------------------------------------
# Scorer unit tests
# ---------------------------------------------------------------------------

class TestScorer(unittest.TestCase):

    def _make_match(self, pattern_name, events_data):
        from core.detector import SequenceMatch, Event
        pattern = PATTERNS_BY_NAME[pattern_name]
        events = [Event.from_dict(e) for e in events_data]
        m = SequenceMatch(pattern=pattern, user_id="u1", matched_events=events)
        score_match(m)
        return m

    def test_private_ip_reduces_score(self):
        # offset=200 keeps duration > 20% of the 900s window so the fast-sequence
        # bonus does NOT fire; only the same-session (+0.05) and private-IP (-0.05)
        # adjustments apply, netting to the base confidence exactly.
        evs = [
            make_event("impossible_travel", ip="192.168.1.1", offset=0),
            make_event("tor_exit", ip="192.168.1.1", offset=200),
        ]
        m = self._make_match("impossible_travel_tor", evs)
        # Private IP (-0.05) and same-session (+0.05) cancel; score == base confidence.
        # Without the private-IP penalty the score would be above base, so this
        # assertion confirms the penalty is being applied.
        self.assertLessEqual(m.score, PATTERNS_BY_NAME["impossible_travel_tor"].confidence)

    def test_explanation_contains_pattern_name(self):
        evs = [
            make_event("impossible_travel", offset=0),
            make_event("tor_exit", offset=60),
        ]
        m = self._make_match("impossible_travel_tor", evs)
        self.assertIn("impossible_travel_tor", m.explanation)

    def test_score_always_in_range(self):
        for pattern in PATTERNS:
            steps = pattern.steps
            evs = [make_event(s, offset=i * 10) for i, s in enumerate(steps)]
            p = PATTERNS_BY_NAME[pattern.name]
            events_obj = [Event.from_dict(e) for e in evs]
            from core.detector import SequenceMatch
            m = SequenceMatch(pattern=p, user_id="u1", matched_events=events_obj)
            score_match(m)
            self.assertGreaterEqual(m.score, 0.0, f"score < 0 for {pattern.name}")
            self.assertLessEqual(m.score, 1.0, f"score > 1 for {pattern.name}")


# ---------------------------------------------------------------------------
# Pattern definition tests
# ---------------------------------------------------------------------------

class TestPatternDefinitions(unittest.TestCase):

    def test_all_patterns_have_names(self):
        for p in PATTERNS:
            self.assertTrue(p.name)

    def test_all_confidences_in_range(self):
        for p in PATTERNS:
            self.assertGreaterEqual(p.confidence, 0.0)
            self.assertLessEqual(p.confidence, 1.0)

    def test_all_patterns_have_at_least_two_steps(self):
        for p in PATTERNS:
            self.assertGreaterEqual(len(p.steps), 2)

    def test_invalid_confidence_raises(self):
        with self.assertRaises(ValueError):
            AttackPattern(
                name="bad", steps=["a", "b"],
                window_seconds=60, confidence=1.5,
                description="bad",
            )

    def test_single_step_raises(self):
        with self.assertRaises(ValueError):
            AttackPattern(
                name="bad", steps=["a"],
                window_seconds=60, confidence=0.5,
                description="bad",
            )


# ---------------------------------------------------------------------------
# Integration: detect() across all patterns at once
# ---------------------------------------------------------------------------

class TestDetectAll(unittest.TestCase):

    def test_detects_multiple_patterns_simultaneously(self):
        events = [
            # ATO_chain for user alice
            make_event("login_success", user_id="alice", offset=0, session_id="sa"),
            make_event("new_device", user_id="alice", offset=30, session_id="sa"),
            make_event("payment", user_id="alice", offset=60, session_id="sa"),
            make_event("geo_change", user_id="alice", offset=90, session_id="sa"),
            # impossible_travel_tor for user bob
            make_event("impossible_travel", user_id="bob", offset=0, session_id="sb"),
            make_event("tor_exit", user_id="bob", offset=60, session_id="sb"),
        ]
        detector = SequenceDetector()
        matches = detector.detect(events)
        pattern_names = {m.pattern.name for m in matches}
        self.assertIn("ATO_chain", pattern_names)
        self.assertIn("impossible_travel_tor", pattern_names)

    def test_no_false_positives_on_unrelated_events(self):
        events = [
            make_event("page_view", offset=0),
            make_event("logout", offset=30),
            make_event("login_success", offset=60),
        ]
        detector = SequenceDetector()
        matches = detector.detect(events)
        self.assertEqual(len(matches), 0)


if __name__ == "__main__":
    unittest.main()
