import json
import os
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

RISK_REPORT = ROOT / "reports" / "risk-report.json"
AI_REPORT = ROOT / "reports" / "ai-report.json"

MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")
API_KEY = os.environ.get("GEMINI_API_KEY")

GEMINI_URL = (
    f"https://generativelanguage.googleapis.com/v1beta/"
    f"models/{MODEL}:generateContent"
)

if not API_KEY:
    raise ValueError("Missing GEMINI_API_KEY environment variable.")

# Read risk report
with open(RISK_REPORT, encoding="utf-8") as file:
    risk_data = json.load(file)

# AI instructions
prompt = f"""
You are an AWS infrastructure security and DevSecOps expert.

Analyze the following infrastructure risk report.

For each finding, provide:
1. Resource name
2. Existing severity
3. Security risk explanation
4. Potential impact
5. Recommended remediation
6. Corrected Terraform code snippet

Rules:
- Suggest only minimal changes required.
- Do not introduce unrelated infrastructure.
- Do not introduce unnecessary network rules.
- Do not invent resource names, AMI IDs or dependencies.
- Highlight remediation that could introduce cloud costs.
- If context is insufficient, state it explicitly.
- Provide one analysis entry per original finding.
- Prioritize critical and high severity findings.
- Preserve original resource names and severity.
- Do not modify the original risk score.
- Keep explanations concise.
- Return Terraform snippets as plain HCL strings.
- Do not manually escape quotes or newlines.
- Do not include Markdown code fences.
- All recommendations require human review.
- Return only valid JSON matching the response schema.

Risk report:
{json.dumps(risk_data, indent=2)}
"""

fields = [
    "resource",
    "severity",
    "risk_explanation",
    "potential_impact",
    "recommended_remediation",
    "terraform_snippet"
]

# Gemini structured output schema
schema = {
    "type": "OBJECT",
    "properties": {
        "findings": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    field: {"type": "STRING"}
                    for field in fields
                },
                "required": fields
            }
        }
    },
    "required": ["findings"]
}

# Gemini API payload
payload = {
    "contents": [
        {
            "role": "user",
            "parts": [
                {"text": prompt}
            ]
        }
    ],
    "generationConfig": {
        "temperature": 0,
        "maxOutputTokens": 16384,
        "responseMimeType": "application/json",
        "responseSchema": schema
    }
}

request = urllib.request.Request(
    GEMINI_URL,
    data=json.dumps(payload).encode("utf-8"),
    headers={
        "Content-Type": "application/json",
        "x-goog-api-key": API_KEY
    },
    method="POST"
)

print("Running AI infrastructure risk analysis via Gemini...")

try:
    with urllib.request.urlopen(request, timeout=180) as response:
        result = json.loads(response.read().decode("utf-8"))

except urllib.error.HTTPError as e:
    print(f"Gemini API Error {e.code}:")
    print(e.read().decode("utf-8"))
    raise

except urllib.error.URLError as e:
    raise RuntimeError(f"Gemini connection failed: {e.reason}")

# Extract Gemini response
candidates = result.get("candidates", [])

if not candidates:
    raise RuntimeError(f"No Gemini response: {json.dumps(result)}")

candidate = candidates[0]
finish_reason = candidate.get("finishReason")

if finish_reason != "STOP":
    raise RuntimeError(f"Incomplete Gemini response: {finish_reason}")

parts = candidate.get("content", {}).get("parts", [])

response_text = "".join(
    part.get("text", "")
    for part in parts
    if not part.get("thought", False)
)

if not response_text.strip():
    raise RuntimeError("Gemini returned an empty response.")

try:
    ai_analysis = json.loads(response_text)
except json.JSONDecodeError as e:
    raise RuntimeError(f"Invalid JSON from Gemini: {e}")

# Validate generated findings
findings = ai_analysis.get("findings")

if not isinstance(findings, list):
    raise RuntimeError("Missing or invalid findings array.")

for finding in findings:
    if not isinstance(finding, dict) or any(
        not isinstance(finding.get(field), str)
        for field in fields
    ):
        raise RuntimeError("Invalid AI finding structure.")

if len(findings) != len(risk_data["findings"]):
    raise RuntimeError("AI finding count does not match risk report.")

# Preserve original risk score
final_report = {
    "model": MODEL,
    "risk_score": risk_data["risk_score"],
    "risk_level": risk_data["risk_level"],
    "ai_analysis": ai_analysis
}

AI_REPORT.parent.mkdir(parents=True, exist_ok=True)

with open(AI_REPORT, "w", encoding="utf-8") as file:
    json.dump(final_report, file, indent=4, ensure_ascii=False)

print(f"AI report generated: {AI_REPORT}")