
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports/risk-report.json"

THRESHOLD = 50

try:
    report = json.loads(REPORT.read_text(encoding="utf-8"))

    score = report["risk_score"]
    level = report["risk_level"]
    total = report["total_findings"]
    counts = report["severity_summary"]
    critical = counts["CRITICAL"]

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Invalid risk score")

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if type(counts[severity]) is not int or counts[severity] < 0:
            raise ValueError("Invalid severity count")

    if total != sum(counts.values()):
        raise ValueError("Inconsistent finding counts")

except (OSError, ValueError, KeyError, TypeError) as exc:
    print(f"ERROR: Invalid or missing risk report: {exc}")
    sys.exit(1)

reasons = []

if critical > 0:
    reasons.append(f"{critical} Critical finding(s) detected")

if score >= THRESHOLD:
    reasons.append(f"Risk score {score} reached threshold {THRESHOLD}")

decision = "FAIL" if reasons else "PASS"

print("\n===== INFRASTRUCTURE RISK GATE =====")
print(f"Risk Score        : {score}/100")
print(f"Risk Level        : {level}")
print(f"Threshold         : {THRESHOLD}")
print(f"Critical Findings : {critical}")
print(f"Decision          : {decision}")

for reason in reasons:
    print(f"Reason: {reason}")

if "--summary-only" in sys.argv:

    summary = f"""
## Infrastructure Risk Intelligence

| Metric | Result |
|---|---|
| Risk Score | {score}/100 |
| Risk Level | {level} |
| Critical Findings | {critical} |
| High Findings | {counts["HIGH"]} |
| Medium Findings | {counts["MEDIUM"]} |
| Low Findings | {counts["LOW"]} |
| Total Findings | {total} |
| Risk Threshold | {THRESHOLD} |
| Gate Decision | {decision} |

### Decision Details

"""

    summary += "\n".join(
        f"- {reason}" for reason in reasons
    ) if reasons else "- Risk acceptance policy satisfied."

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")

    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(summary + "\n")
    else:
        print(summary)

    sys.exit(0)

sys.exit(1 if reasons else 0)
