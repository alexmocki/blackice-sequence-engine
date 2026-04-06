# blackice-sequence-engine

**Multi-step attack chain detection for security engineers.**
Detect account takeover, credential stuffing, and impossible-travel patterns
across login event streams — with scored, explainable results.

Used in production at **[blackicehq.com](https://blackicehq.com)**.

---

## What it does

Most fraud detection systems look at individual events in isolation.
Real attackers operate in *sequences* — they log in, register a device,
make a payment, and pivot to a new geography, all within minutes.

`blackice-sequence-engine` ingests a stream of security events and matches
them against declarative attack patterns with configurable time windows.
Each match is scored 0–1 with a plain-English explanation of the adjustments
made.

```
login_success → new_device → payment → geo_change
                                         ↑
                               Detected: ATO_chain  score=0.9700
```

---

## Built-in patterns

| Pattern | Steps | Window | Base confidence |
|---------|-------|--------|-----------------|
| `ATO_chain` | `login_success → new_device → payment → geo_change` | 1 hour | 0.92 |
| `credential_stuffing_burst` | `failed_login × 3 → login_success` (same IP) | 5 min | 0.85 |
| `impossible_travel_tor` | `impossible_travel → tor_exit` | 15 min | 0.88 |
| `account_takeover_payment` | `new_device_login → payment` | 5 min | 0.90 |

Patterns are defined as plain Python dataclasses in `core/patterns.py` —
no DSL, no config files.

---

## Example

### Input

```python
events = [
    {"event_id": "e1", "event_type": "login_success",  "user_id": "bob",
     "timestamp": 1731571200, "ip": "185.220.101.5", "session_id": "s1",
     "metadata": {"country": "RU"}},

    {"event_id": "e2", "event_type": "new_device",     "user_id": "bob",
     "timestamp": 1731571245, "ip": "185.220.101.5", "session_id": "s1",
     "metadata": {"device_fingerprint": "fp_001"}},

    {"event_id": "e3", "event_type": "payment",        "user_id": "bob",
     "timestamp": 1731571290, "ip": "185.220.101.5", "session_id": "s1",
     "metadata": {"amount_usd": 499.99, "merchant": "crypto-exchange.io"}},

    {"event_id": "e4", "event_type": "geo_change",     "user_id": "bob",
     "timestamp": 1731571840, "ip": "91.108.4.200",  "session_id": "s1",
     "metadata": {"old_country": "RU", "new_country": "NL"}},
]
```

### Detection

```python
from core.detector import SequenceDetector

detector = SequenceDetector()
matches  = detector.detect(events)

for m in matches:
    print(m.to_dict())
```

### Output

```json
{
  "pattern": "ATO_chain",
  "user_id": "bob",
  "score": 0.9700,
  "explanation": "Base confidence for 'ATO_chain': 0.92. +0.05 all 4 events share session 's1'. +0.02 2 distinct IPs across steps — suggests distributed or proxied attack. Final score: 0.9700.",
  "duration_seconds": 640.0,
  "matched_event_ids": ["e1", "e2", "e3", "e4"],
  "start_ts": 1731571200.0,
  "end_ts": 1731571840.0
}
```

---

## Scoring

Each match starts from the pattern's base confidence and is adjusted by
contextual signals:

| Signal | Adjustment |
|--------|-----------|
| All events share the same `session_id` | +0.05 |
| Sequence completed in < 20% of the time window | +0.03 |
| Multiple distinct IPs across steps | +0.02 |
| Source IP is a private/internal range | −0.05 |
| Sequence spans > 90% of the allowed window | −0.03 |

The final score is clamped to `[0.0, 1.0]`.

---

## Project structure

```
blackice-sequence-engine/
├── core/
│   ├── __init__.py
│   ├── detector.py     # SequenceDetector — main detection engine
│   ├── patterns.py     # Declarative AttackPattern definitions
│   └── scorer.py       # Contextual scoring with explanations
├── examples/
│   └── ato_chain.ipynb # Jupyter walkthrough with visualisation
├── tests/
│   └── test_detector.py
└── README.md
```

---

## Running the tests

```bash
python -m pytest tests/ -v
# or without pytest:
python -m unittest discover tests/
```

---

## Adding a custom pattern

```python
from core.patterns import AttackPattern, PATTERNS

PATTERNS.append(AttackPattern(
    name="session_hijack_exfil",
    steps=["session_token_reuse", "bulk_data_export"],
    window_seconds=600,
    confidence=0.87,
    description="Reused session token immediately followed by a bulk data export.",
    tags=["session_hijack", "exfiltration", "T1539"],
))
```

Then pass it to the detector:

```python
from core.detector import SequenceDetector
detector = SequenceDetector()   # picks up all patterns in PATTERNS automatically
```

---

## Zero dependencies

The engine uses only the Python standard library (`dataclasses`, `ipaddress`,
`typing`, `itertools`). No pandas, no numpy, no external packages required.

---

## Production use

This engine powers real-time attack chain detection at
**[blackicehq.com](https://blackicehq.com)** — processing millions of login
events per day with sub-millisecond per-event overhead.

---

## License

MIT
