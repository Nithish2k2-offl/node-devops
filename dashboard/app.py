
import json
import hashlib
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"

RISK_REPORT = REPORTS / "risk-report.json"
AI_REPORT = REPORTS / "ai-report.json"
HISTORY_DB = REPORTS / "risk-history.db"

RISK_THRESHOLD = 50

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

COLORS = {
    "CRITICAL": "#DC2626",
    "HIGH": "#EA580C",
    "MEDIUM": "#EAB308",
    "LOW": "#16A34A"
}

st.set_page_config(
    page_title="Infrastructure Risk Intelligence",
    page_icon="🛡️",
    layout="wide"
)

# ---------- LOAD REPORTS ----------

def load_report(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file)


if not RISK_REPORT.exists():
    st.error("Risk report not found. Run risk_engine.py first.")
    st.stop()

try:
    risk_data = load_report(RISK_REPORT)
except (OSError, json.JSONDecodeError) as e:
    st.error(f"Unable to read risk report: {e}")
    st.stop()

findings = risk_data.get("findings", [])
score = risk_data.get("risk_score", 0)
level = risk_data.get("risk_level", "UNKNOWN")

severity_counts = Counter(
    f.get("severity", "UNKNOWN").upper()
    for f in findings
)

summary = {
    severity: severity_counts.get(severity, 0)
    for severity in SEVERITIES
}

gate_failed = (
    score >= RISK_THRESHOLD
    or summary["CRITICAL"] > 0
)

gate_status = "FAIL" if gate_failed else "PASS"

ai_data = {}
ai_findings = []
ai_warning = None

if AI_REPORT.exists():
    try:
        candidate = load_report(AI_REPORT)

        if (
            AI_REPORT.stat().st_mtime_ns
            < RISK_REPORT.stat().st_mtime_ns
            or candidate.get("risk_score") != score
            or candidate.get("risk_level") != level
        ):
            ai_warning = "AI report may be outdated. Regenerate it."
        else:
            analysis = candidate.get("ai_analysis", {})
            entries = analysis.get(
                "findings",
                analysis.get("analysis", [])
            )

            original_keys = Counter(
                (f.get("resource"), f.get("severity"))
                for f in findings
            )

            ai_keys = Counter(
                (f.get("resource"), f.get("severity"))
                for f in entries
            )

            if original_keys != ai_keys:
                ai_warning = "AI findings do not match the risk report."
            else:
                ai_data = candidate
                ai_findings = entries

    except (OSError, ValueError, TypeError, AttributeError) as e:
        ai_warning = f"Unable to load AI report: {e}"

else:
    ai_warning = "AI report not found."

# ---------- SAVE RISK HISTORY ----------

def save_history():
    fingerprint = hashlib.sha256(
        json.dumps(
            risk_data,
            sort_keys=True
        ).encode("utf-8")
    ).hexdigest()

    scan_time = datetime.fromtimestamp(
        RISK_REPORT.stat().st_mtime,
        tz=timezone.utc
    ).isoformat()

    with sqlite3.connect(HISTORY_DB) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS risk_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT,
                fingerprint TEXT UNIQUE,
                risk_score INTEGER,
                risk_level TEXT,
                total_findings INTEGER,
                critical INTEGER,
                high INTEGER,
                medium INTEGER,
                low INTEGER
            )
        """)

        conn.execute("""
            INSERT OR IGNORE INTO risk_history (
                scan_time, fingerprint,
                risk_score, risk_level,
                total_findings, critical,
                high, medium, low
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_time,
            fingerprint,
            score,
            level,
            len(findings),
            summary["CRITICAL"],
            summary["HIGH"],
            summary["MEDIUM"],
            summary["LOW"]
        ))


def load_history():
    with sqlite3.connect(HISTORY_DB) as conn:
        return pd.read_sql_query(
            "SELECT * FROM risk_history ORDER BY scan_time",
            conn
        )


save_history()
history = load_history()

# ---------- SIDEBAR ----------

st.sidebar.title("Risk Intelligence")

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Security Findings",
        "AI Remediation",
        "Risk History",
        "Reports"
    ]
)

st.sidebar.divider()

st.sidebar.caption("Security Engines")
st.sidebar.write("Checkov + OPA")

st.sidebar.caption("AI Engine")
st.sidebar.write(ai_data.get("model", "Not available"))

st.sidebar.caption("Security Gate")
st.sidebar.write(f"{gate_status} — Threshold: {RISK_THRESHOLD}")

st.sidebar.caption("Last risk report — UTC")
st.sidebar.write(
    datetime.fromtimestamp(
        RISK_REPORT.stat().st_mtime,
        tz=timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S")
)

if st.sidebar.button("Refresh Reports"):
    st.rerun()

# ---------- OVERVIEW ----------

if page == "Overview":

    st.title("Infrastructure Risk Intelligence")
    st.caption("AI-powered infrastructure security and compliance")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Risk Score", f"{score}/100")
    c2.metric("Risk Level", level)
    c3.metric("Total Findings", len(findings))
    c4.metric("Security Gate", gate_status)

    st.divider()

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Critical", summary["CRITICAL"])
    c2.metric("High", summary["HIGH"])
    c3.metric("Medium", summary["MEDIUM"])
    c4.metric("Low", summary["LOW"])

    left, right = st.columns(2)

    with left:
        st.subheader("Infrastructure Risk Score")

        gauge = go.Figure(go.Indicator(
            mode="gauge+number",
            value=score,
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#475569"},
                "steps": [
                    {"range": [0, 25], "color": "#DCFCE7"},
                    {"range": [25, 50], "color": "#FEF9C3"},
                    {"range": [50, 75], "color": "#FFEDD5"},
                    {"range": [75, 100], "color": "#FECACA"}
                ],
                "threshold": {
                    "line": {"color": "#DC2626", "width": 4},
                    "value": RISK_THRESHOLD
                }
            }
        ))

        st.plotly_chart(gauge, width="stretch")

    with right:
        st.subheader("Severity Distribution")

        severity_df = pd.DataFrame({
            "Severity": list(summary.keys()),
            "Count": list(summary.values())
        })

        fig = px.bar(
            severity_df,
            x="Severity",
            y="Count",
            color="Severity",
            color_discrete_map=COLORS,
            text="Count"
        )

        fig.update_layout(showlegend=False)
        st.plotly_chart(fig, width="stretch")

    st.subheader("Affected Resources")

    if findings:
        resources = Counter(
            f.get("resource", "Unknown")
            for f in findings
        )

        resource_df = pd.DataFrame({
            "Resource": list(resources.keys()),
            "Findings": list(resources.values())
        })

        fig = px.bar(
            resource_df,
            x="Findings",
            y="Resource",
            orientation="h",
            text="Findings"
        )

        st.plotly_chart(fig, width="stretch")
    else:
        st.success("No infrastructure findings.")

    if gate_failed:
        st.error("Infrastructure changes failed the security gate.")
    else:
        st.success("Infrastructure changes passed the security gate.")

    if ai_warning:
        st.warning(ai_warning)

# ---------- SECURITY FINDINGS ----------

elif page == "Security Findings":

    st.title("Security Findings")

    selected = st.multiselect(
        "Filter by severity",
        SEVERITIES,
        default=SEVERITIES
    )

    search = st.text_input("Search resource or vulnerability")

    rows = []

    for finding in findings:

        severity = finding.get("severity", "UNKNOWN")
        resource = finding.get("resource", "Unknown")

        messages = finding.get("messages", [])
        sources = finding.get("sources", [])

        if isinstance(messages, list):
            messages = " | ".join(map(str, messages))

        if isinstance(sources, list):
            sources = ", ".join(map(str, sources))

        if severity not in selected:
            continue

        if search.lower() not in (
            resource + " " + str(messages)
        ).lower():
            continue

        rows.append({
            "Resource": resource,
            "Severity": severity,
            "Finding": messages,
            "Source": sources,
            "Risk Points": finding.get("risk_points", 0)
        })

    st.caption(f"{len(rows)} matching findings")

    st.dataframe(
        pd.DataFrame(rows),
        width="stretch",
        hide_index=True
    )

# ---------- AI REMEDIATION ----------

elif page == "AI Remediation":

    st.title("AI Remediation Recommendations")
    st.caption("AI-generated suggestions requiring human review")

    if ai_warning:
        st.warning(ai_warning)

    elif not ai_findings:
        st.info("No AI recommendations available.")

    else:
        selected = st.multiselect(
            "Filter severity",
            SEVERITIES,
            default=SEVERITIES
        )

        ordered = sorted(
            ai_findings,
            key=lambda f: SEVERITIES.index(f["severity"])
            if f.get("severity") in SEVERITIES
            else 99
        )

        for index, finding in enumerate(ordered, start=1):

            severity = finding.get("severity", "UNKNOWN")
            resource = finding.get("resource", "Unknown")

            if severity not in selected:
                continue

            with st.expander(
                f"{index}. [{severity}] {resource}"
            ):
                st.subheader("Risk Explanation")
                st.write(finding.get("risk_explanation", "N/A"))

                st.subheader("Potential Impact")
                st.write(finding.get("potential_impact", "N/A"))

                st.subheader("Recommended Remediation")
                st.write(
                    finding.get(
                        "recommended_remediation",
                        finding.get("remediation", "N/A")
                    )
                )

                st.subheader("Terraform Fix")

                snippet = finding.get(
                    "terraform_snippet",
                    finding.get("corrected_code", "")
                )

                if snippet:
                    st.code(snippet, language="hcl")
                else:
                    st.info("No reliable Terraform snippet available.")

                st.caption(
                    "Validate dependencies and costs before applying."
                )

# ---------- RISK HISTORY ----------

elif page == "Risk History":

    st.title("Historical Risk Analysis")

    history["scan_time"] = pd.to_datetime(
        history["scan_time"],
        utc=True
    )

    if len(history) > 1:

        previous = int(history.iloc[-2]["risk_score"])
        latest = int(history.iloc[-1]["risk_score"])

        st.metric(
            "Latest Risk Score",
            f"{latest}/100",
            delta=latest - previous,
            delta_color="inverse"
        )

    else:
        st.info("Generate a changed risk report to build history.")

    fig = px.line(
        history,
        x="scan_time",
        y="risk_score",
        markers=True
    )

    fig.add_hline(
        y=RISK_THRESHOLD,
        line_dash="dash",
        line_color="#DC2626"
    )

    fig.update_yaxes(range=[0, 100])

    st.plotly_chart(fig, width="stretch")

    fig2 = px.bar(
        history,
        x="scan_time",
        y=["critical", "high", "medium", "low"],
        barmode="stack",
        color_discrete_map={
            k.lower(): v for k, v in COLORS.items()
        }
    )

    st.plotly_chart(fig2, width="stretch")

    st.dataframe(
        history.drop(columns=["id", "fingerprint"]),
        width="stretch",
        hide_index=True
    )

# ---------- CONSOLIDATED REPORTS ----------

elif page == "Reports":

    st.title("Consolidated Reports")

    consolidated = {
        "risk_score": score,
        "risk_level": level,
        "security_gate": gate_status,
        "gate_threshold": RISK_THRESHOLD,
        "total_findings": len(findings),
        "severity_summary": summary,
        "security_findings": findings,
        "ai_model": ai_data.get("model"),
        "ai_status": ai_warning or "Available",
        "ai_recommendations": ai_findings
    }

    st.download_button(
        "Download Consolidated Report (JSON)",
        data=json.dumps(consolidated, indent=4),
        file_name="consolidated-risk-report.json",
        mime="application/json"
    )

    st.download_button(
        "Download Security Findings (CSV)",
        data=pd.DataFrame(findings).to_csv(index=False),
        file_name="security-findings.csv",
        mime="text/csv"
    )

    st.download_button(
        "Download Risk History (CSV)",
        data=history.drop(
            columns=["id", "fingerprint"]
        ).to_csv(index=False),
        file_name="risk-history.csv",
        mime="text/csv"
    )

    if ai_findings:
        st.download_button(
            "Download AI Remediation (CSV)",
            data=pd.DataFrame(ai_findings).to_csv(index=False),
            file_name="ai-remediation.csv",
            mime="text/csv"
        )

    st.subheader("Consolidated Report Preview")
    st.json(consolidated)
