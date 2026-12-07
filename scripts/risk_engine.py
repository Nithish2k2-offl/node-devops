
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
REPORTS.mkdir(exist_ok=True)

WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 5,
    "LOW": 2
}

# Local severity mapping for checks without severity metadata
CHECKOV_SEVERITY = {
    "CKV_AWS_24": "CRITICAL",
    "CKV_AWS_25": "HIGH"
}

findings = {}


def run_json(command, allowed_codes=(0,)):
    result = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    if result.returncode not in allowed_codes:
        raise RuntimeError(
            f"Command failed: {command[0]}\n"
            f"{result.stderr}\n{result.stdout}"
        )

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Invalid JSON from {command[0]}:\n"
            f"{result.stdout[:1000]}\n{result.stderr}"
        ) from exc


def save_json(filename, data):
    path = REPORTS / filename
    path.write_text(
        json.dumps(data, indent=2),
        encoding="utf-8"
    )


def add_finding(key, resource, severity, message, source):
    if severity not in WEIGHTS:
        severity = "MEDIUM"

    if key in findings:
        existing = findings[key]

        if source not in existing["sources"]:
            existing["sources"].append(source)

        if WEIGHTS[severity] > WEIGHTS[existing["severity"]]:
            existing["severity"] = severity

        if message not in existing["messages"]:
            existing["messages"].append(message)

    else:
        findings[key] = {
            "resource": resource,
            "severity": severity,
            "messages": [message],
            "sources": [source]
        }

####################################
# STEP 1: REFRESH TERRAFORM JSON

subprocess.run(
    [sys.executable, str(ROOT / "scripts/terraform_to_json.py")],
    cwd=ROOT,
    check=True
)

#####################################
# STEP 2: RUN CHECKOV

print("\nRunning Checkov...")

checkov = shutil.which("checkov")

if not checkov:
    raise RuntimeError("Checkov not found. Activate your venv.")

checkov_data = run_json(
    [
        sys.executable,
        "-m", "checkov.main",
        "-d", "terraform",
        "--framework", "terraform",
        "--output", "json",
        "--quiet"
    ],
    allowed_codes=(0, 1)
)

save_json("checkov-report.json", checkov_data)

reports = (
    checkov_data
    if isinstance(checkov_data, list)
    else [checkov_data]
)

if not reports:
    raise RuntimeError("Checkov returned no scan reports.")

for report in reports:

    if "results" not in report or "summary" not in report:
        raise RuntimeError("Unexpected Checkov report format.")

    if report["summary"].get("parsing_errors", 0):
        raise RuntimeError("Checkov reported Terraform parsing errors.")

    for check in report["results"].get("failed_checks", []):

        check_id = check["check_id"]
        resource = check.get("resource", "unknown")
        message = check.get("check_name", check_id)

        severity = CHECKOV_SEVERITY.get(
            check_id,
            str(check.get("severity") or "MEDIUM").upper()
        )

        # Map known equivalent SSH checks to a shared key
        if check_id == "CKV_AWS_24":
            key = f"PUBLIC_SSH:{resource}"
        else:
            key = f"{check_id}:{resource}"

        add_finding(
            key,
            resource,
            severity,
            message,
            "Checkov"
        )

######################################
# STEP 3: RUN OPA

print("Running OPA...")

opa_executable = shutil.which("opa")

if not opa_executable:
    local_opa = ROOT / "opa.exe"

    if local_opa.is_file():
        opa_executable = str(local_opa)
    else:
        raise RuntimeError("OPA executable not found.")

opa_data = run_json([
    opa_executable,
    "eval",
    "-d", "policies/security.rego",
    "-i", "terraform-input.json",
    "--format", "json",
    "data.security.deny"
])

save_json("opa-report.json", opa_data)

# Extract OPA findings

opa_results = opa_data.get("result", [])

if not opa_results:
    raise RuntimeError("OPA returned an undefined policy result.")

for result in opa_results:

    for expression in result.get("expressions", []):

        violations = expression.get("value")

        if not isinstance(violations, list):
            raise RuntimeError("Unexpected OPA violation format.")

        for message in violations:

            if not isinstance(message, str):
                raise RuntimeError("Unexpected OPA message format.")

            severity = "MEDIUM"
            resource = "unknown"

            # Extract severity from the OPA message
            severity_match = re.match(
                r"^(CRITICAL|HIGH|MEDIUM|LOW):\s*(.*)$",
                message,
                re.IGNORECASE
            )

            if severity_match:
                severity = severity_match.group(1).upper()
                description = severity_match.group(2)
            else:
                description = message

            # Identify public SSH vulnerabilities
            ssh_match = re.fullmatch(
                r"(\S+) exposes SSH to the internet",
                description,
                re.IGNORECASE
            )

            if ssh_match:
                resource = ssh_match.group(1)

                if not resource.startswith("aws_security_group."):
                    resource = f"aws_security_group.{resource}"

                # Same key used by Checkov CKV_AWS_24
                key = f"PUBLIC_SSH:{resource}"

            else:
                key = f"OPA:{message}"

            add_finding(
                key,
                resource,
                severity,
                message,
                "OPA"
            )
######################################
# STEP 4: CALCULATE RISK

counts = {severity: 0 for severity in WEIGHTS}

for finding in findings.values():
    severity = finding["severity"]
    counts[severity] += 1
    finding["risk_points"] = WEIGHTS[severity]

raw_score = sum(
    counts[level] * WEIGHTS[level]
    for level in WEIGHTS
)

score = min(100, raw_score)

if score >= 75:
    risk_level = "CRITICAL"
elif score >= 50:
    risk_level = "HIGH"
elif score >= 25:
    risk_level = "MEDIUM"
elif score > 0:
    risk_level = "LOW"
else:
    risk_level = "NO DETECTED RISK"

#######################################
# STEP 5: GENERATE CONSOLIDATED REPORT.

report = {
    "risk_score": score,
    "raw_risk_score": raw_score,
    "risk_level": risk_level,
    "total_findings": len(findings),
    "severity_summary": counts,
    "findings": sorted(
        findings.values(),
        key=lambda item: item["risk_points"],
        reverse=True
    )
}

save_json("risk-report.json", report)

print("\n===== INFRASTRUCTURE RISK REPORT =====\n")
print(f"Risk Score     : {score}/100")
print(f"Risk Level     : {risk_level}")
print(f"Total Findings : {len(findings)}")

for level, count in counts.items():
    print(f"{level:15}: {count}")

print("\nReport saved to reports/risk-report.json")
