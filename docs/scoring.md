# Scoring model

Per-asset leak risk (0-100, higher is worse): exposure base (internet 24,
partner 14, internal 5) scaled by classification (public x0.1, internal
x0.5, confidential/regulated x1.0) plus classification points (public 0,
internal 8, confidential 14, regulated 24), plus a log-scaled
record-volume term for sensitive data capped at 15, plus 8 each for
missing encryption at rest, missing access logging, and missing DLP on an
external path, plus 4 each
for missing or over-730-day retention, no owner, and a review older than
180 days.

Overall safety score = 100 - (0.6 x worst asset risk + 0.4 x average risk).
The worst asset dominates because double extortion needs only one
publishable store. Grades: A >= 90, B >= 75, C >= 60, D >= 40, F below.
Verdicts: LOW-LEAK-RISK, GUARDED, EXPOSED, HIGH-LEAK-RISK, CRITICAL.
