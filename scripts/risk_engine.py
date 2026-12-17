
import json
import re
import hcl2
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
    # CRITICAL
    "CKV_AWS_24": "CRITICAL",  # Public SSH
    "CKV_AWS_25": "CRITICAL",  # Public RDP

    # HIGH
    "CKV_AWS_3": "HIGH",      # EBS encryption
    "CKV_AWS_16": "HIGH",     # RDS encryption
    "CKV_AWS_17": "HIGH",     # Public RDS
    "CKV_AWS_19": "HIGH",     # S3 encryption
    "CKV_AWS_20": "HIGH",     # Public S3 ACL
    "CKV_AWS_35": "HIGH",     # CloudTrail encryption
    "CKV_AWS_251": "HIGH",    # CloudTrail logging
    "CKV2_AWS_6": "HIGH",     # S3 public access block

    # MEDIUM
    "CKV_AWS_18": "MEDIUM",   # S3 access logging
    "CKV_AWS_21": "MEDIUM",   # S3 versioning
    "CKV_AWS_36": "MEDIUM",   # CloudTrail validation
    "CKV_AWS_133": "MEDIUM",  # RDS backup policy

    # LOW
    "CKV_AWS_23": "LOW",      # Security group descriptions
}

CHECKOV_RISK_KEYS = {
    "CKV_AWS_24": "PUBLIC_SSH",
    "CKV_AWS_25": "PUBLIC_RDP",
    "CKV_AWS_3": "EBS_ENCRYPTION",
    "CKV_AWS_16": "RDS_ENCRYPTION",
    "CKV_AWS_17": "PUBLIC_RDS",
    "CKV_AWS_20": "PUBLIC_S3",
    "CKV_AWS_251": "CLOUDTRAIL_LOGGING",
    "CKV_AWS_21": "S3_VERSIONING",
}

OPA_RISK_KEYS = {
    "exposes ssh": "PUBLIC_SSH",
    "exposes rdp": "PUBLIC_RDP",
    "ebs encryption disabled": "EBS_ENCRYPTION",
    "rds encryption disabled": "RDS_ENCRYPTION",
    "publicly accessible rds": "PUBLIC_RDS",
    "public s3 bucket acl": "PUBLIC_S3",
    "cloudtrail logging disabled": "CLOUDTRAIL_LOGGING",
    "s3 versioning disabled": "S3_VERSIONING",
}

def get_opa_risk_key(message):
    for pattern, key in OPA_RISK_KEYS.items():
        if pattern in message.lower():
            return key

    return message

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

def normalize(value):
    if isinstance(value, str):
        if value.startswith('"') and value.endswith('"'):
            try:
                return json.loads(value)
            except json.JSONDecodeError:
                return value
        return value

    if isinstance(value, list):
        return [normalize(item) for item in value]

    if isinstance(value, dict):
        return {
            normalize(key): normalize(val)
            for key, val in value.items()
            if key != "__is_block__"
        }

    return value

resources = []

for file in (ROOT / "terraform").rglob("*.tf"):
    with file.open(encoding="utf-8") as f:
        config = normalize(hcl2.load(f))

    for block in config.get("resource", []):
        for resource_type, instances in block.items():
            for name, settings in instances.items():
                resources.append({
                    "type": resource_type,
                    "name": name,
                    "config": settings
                })

if not resources:
    raise RuntimeError("No Terraform resources found.")

output = ROOT / "reports" / "terraform-input.json"

output.write_text(
    json.dumps({"resources": resources}, indent=2),
    encoding="utf-8"
)

print(f"Converted {len(resources)} Terraform resources.")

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
        risk_key = CHECKOV_RISK_KEYS.get(check_id, check_id)
        key = f"{risk_key}:{resource}"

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
    "-i", "reports/terraform-input.json",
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
            risk_key = get_opa_risk_key(description)

            RESOURCE_TYPES = {
                "PUBLIC_SSH": "aws_security_group",
                "PUBLIC_RDP": "aws_security_group",
                "EBS_ENCRYPTION": "aws_ebs_volume",
                "RDS_ENCRYPTION": "aws_db_instance",
                "PUBLIC_RDS": "aws_db_instance",
                "PUBLIC_S3": "aws_s3_bucket",
                "CLOUDTRAIL_LOGGING": "aws_cloudtrail",
                "S3_VERSIONING": "aws_s3_bucket_versioning",
            }

            resource = description.split()[0].strip('"')

            if risk_key in RESOURCE_TYPES:
                if "." not in resource:
                    resource = f"{RESOURCE_TYPES[risk_key]}.{resource}"

            elif "exposes database port" in description.lower():
                resource = f"aws_security_group.{resource}"
                risk_key = f"PUBLIC_DB_{description.split()[-1]}"

            elif "allows unrestricted inbound traffic" in description.lower():
                resource = f"aws_security_group.{resource}"
                risk_key = "PUBLIC_ALL_PORTS"

            key = f"{risk_key}:{resource}"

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
