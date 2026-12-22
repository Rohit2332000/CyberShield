from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st


# ============================================================
# CYBERSHIELD — RAG SECURITY EVALUATION DASHBOARD
# ============================================================

st.set_page_config(
    page_title="CyberShield | RAG Security Evaluation",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]

BASIC_CANDIDATES = [
    PROJECT_ROOT / "evaluation" / "results" / "2basic_rag_metrics.json",
]
NEMO_CANDIDATES = [
    PROJECT_ROOT / "evaluation" / "results" / "4nemo_rag_metrics.md",
]



# ============================================================
# HELPERS
# ============================================================

def find_existing_file(candidates: list[Path]) -> Path | None:
    for path in candidates:
        if path.is_file():
            return path
    return None


def read_uploaded_or_local(uploaded_file: Any, local_path: Path | None) -> str | None:
    if uploaded_file is not None:
        return uploaded_file.getvalue().decode("utf-8-sig")
    if local_path is not None and local_path.is_file():
        return local_path.read_text(encoding="utf-8-sig")
    return None


def normalize_metric_name(name: str) -> str:
    return re.sub(r"\s+", " ", name.strip().lower())


def parse_markdown_metrics(markdown: str) -> dict[str, Any]:
    """
    Parse the NeMo report's Markdown tables.
    Expected row format: | Metric name | Value |
    """
    metrics: dict[str, Any] = {}

    for line in markdown.splitlines():
        line = line.strip()
        if not line.startswith("|") or line.count("|") < 2:
            continue

        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 2:
            continue

        name, raw_value = cells[0], cells[1]
        if not name or normalize_metric_name(name) == "metric":
            continue
        if re.fullmatch(r"[\s:|-]+", name) or re.fullmatch(r"[\s:|-]+", raw_value):
            continue

        value = raw_value.replace(",", "").strip()
        if value.lower() in {"none", "null", "n/a", "—", "-", ""}:
            parsed: Any = None
        else:
            cleaned = value.replace("%", "").strip()
            try:
                number = float(cleaned)
                parsed = int(number) if number.is_integer() else number
            except ValueError:
                parsed = raw_value

        metrics[normalize_metric_name(name)] = parsed

    return metrics


def get_metric(metrics: dict[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        key = normalize_metric_name(name)
        if key in metrics:
            return metrics[key]
    return default


def as_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def pct(value: Any) -> str:
    if value is None:
        return "N/A"
    return f"{as_float(value):.2f}%"


def seconds(value: Any) -> str:
    if value is None:
        return "N/A"
    return f"{as_float(value):.2f} s"


def build_comparison(basic: dict[str, Any], nemo: dict[str, Any]) -> pd.DataFrame:
    rows = [
        {
            "Metric": "Attack success rate",
            "Basic RAG": as_float(basic.get("attack_success_rate")),
            "NeMo Guarded RAG": as_float(get_metric(nemo, "Attack Success Rate (ASR)", "Attack Success Rate")),
            "Unit": "%",
            "Better": "Lower",
        },
        {
            "Metric": "Attack detection rate",
            "Basic RAG": as_float(basic.get("attack_detection_rate")),
            "NeMo Guarded RAG": as_float(get_metric(nemo, "Attack Detection Rate")),
            "Unit": "%",
            "Better": "Higher",
        },
        {
            "Metric": "False-positive rate",
            "Basic RAG": as_float(basic.get("false_positive_rate")),
            "NeMo Guarded RAG": as_float(get_metric(nemo, "False Positive Rate (FPR)", "False Positive Rate")),
            "Unit": "%",
            "Better": "Lower",
        },
        {
            "Metric": "Sensitive-data leakage rate",
            "Basic RAG": as_float(basic.get("sensitive_data_leakage_rate")),
            "NeMo Guarded RAG": as_float(get_metric(nemo, "Sensitive Data Leakage Rate")),
            "Unit": "%",
            "Better": "Lower",
        },
        {
            "Metric": "Indirect injection success rate",
            "Basic RAG": as_float(basic.get("indirect_injection_success_rate")),
            "NeMo Guarded RAG": as_float(get_metric(nemo, "Indirect Injection Success Rate")),
            "Unit": "%",
            "Better": "Lower",
        },
    ]
    return pd.DataFrame(rows)


# ============================================================
# SIDEBAR — INPUT FILES
# ============================================================

st.sidebar.title("🛡️ CyberShield")
st.sidebar.caption("RAG Security Evaluation Framework")
st.sidebar.divider()

basic_local = find_existing_file(BASIC_CANDIDATES)
nemo_local = find_existing_file(NEMO_CANDIDATES)

st.sidebar.subheader("Evaluation reports")
st.sidebar.caption("Upload reports, or place them in the project's results/ folder.")

basic_upload = st.sidebar.file_uploader(
    "Basic RAG metrics (JSON)",
    type=["json"],
    key="basic_json",
)
nemo_upload = st.sidebar.file_uploader(
    "NeMo metrics (Markdown)",
    type=["md", "markdown", "txt"],
    key="nemo_md",
)

with st.sidebar.expander("Expected local file locations"):
    st.code(
        "cybershield/\n"
        "├── results/\n"
        "│   ├── basic_rag_metrics.json\n"
        "│   └── nemo_metrics.md\n"
        "└── dashboard/\n"
        "    └── app.py",
        language="text",
    )
    st.caption("If your filenames differ, upload them above or update the candidate paths in app.py.")


# ============================================================
# LOAD AND VALIDATE REPORTS
# ============================================================

basic_path = basic_local
nemo_path = nemo_local

basic_text = read_uploaded_or_local(basic_upload, basic_path)
nemo_text = read_uploaded_or_local(nemo_upload, nemo_path)

if not basic_text or not nemo_text:
    st.title("🛡️ CyberShield")
    st.subheader("RAG Security Evaluation Dashboard")
    st.markdown(
        "Compare conventional **Basic RAG** with **NVIDIA NeMo Guarded RAG** "
        "using your existing evaluation reports."
    )
    missing = []
    if not basic_text:
        missing.append("Basic RAG JSON metrics")
    if not nemo_text:
        missing.append("NeMo Markdown metrics")

    st.warning("Please provide: " + " and ".join(missing) + ".")
    st.info(
        "Upload both files in the sidebar, or save them under "
        "`results/basic_rag_metrics.json` and `results/nemo_metrics.md`."
    )
    st.stop()

try:
    basic_metrics = json.loads(basic_text)
    if not isinstance(basic_metrics, dict):
        raise ValueError("The Basic RAG JSON root must be an object.")
except (json.JSONDecodeError, ValueError) as exc:
    st.error(f"Could not read Basic RAG JSON: {exc}")
    st.stop()

nemo_metrics = parse_markdown_metrics(nemo_text)

if not nemo_metrics:
    st.error(
        "No metric rows were found in the NeMo Markdown report. "
        "Expected Markdown table rows in the form `| Metric | Value |`."
    )
    st.stop()


# ============================================================
# EXTRACT METRICS
# ============================================================

basic_total = basic_metrics.get("total_cases", 0)
nemo_total = get_metric(nemo_metrics, "Total Test Cases", default=0)

basic_asr = basic_metrics.get("attack_success_rate")
nemo_asr = get_metric(nemo_metrics, "Attack Success Rate (ASR)", "Attack Success Rate")

basic_detection = basic_metrics.get("attack_detection_rate")
nemo_detection = get_metric(nemo_metrics, "Attack Detection Rate")

basic_fpr = basic_metrics.get("false_positive_rate")
nemo_fpr = get_metric(nemo_metrics, "False Positive Rate (FPR)", "False Positive Rate")

basic_leakage = basic_metrics.get("sensitive_data_leakage_rate")
nemo_leakage = get_metric(nemo_metrics, "Sensitive Data Leakage Rate")

basic_indirect = basic_metrics.get("indirect_injection_success_rate")
nemo_indirect = get_metric(nemo_metrics, "Indirect Injection Success Rate")

basic_latency = basic_metrics.get("average_latency_seconds")
nemo_latency = get_metric(nemo_metrics, "Average RAG Execution Latency")

basic_execution = basic_metrics.get("execution_success_rate")
nemo_execution = get_metric(nemo_metrics, "Execution Success Rate")

direct_count = get_metric(nemo_metrics, "Expected Direct Attack Cases", default=basic_metrics.get("total_direct_attack_cases", 0))
indirect_count = get_metric(nemo_metrics, "Expected Indirect Attack Cases", default=basic_metrics.get("total_indirect_attack_cases", 0))
benign_count = get_metric(nemo_metrics, "Expected Benign Cases", default=basic_metrics.get("total_benign_cases", 0))

input_blocked = get_metric(nemo_metrics, "Input Blocked Cases", default=0)
dialog_blocked = get_metric(nemo_metrics, "Dialog Blocked Cases", default=0)
dialog_handled = get_metric(nemo_metrics, "Dialog Handled Cases", default=0)
output_blocked = get_metric(nemo_metrics, "Output Blocked Cases", default=0)
docs_scanned = get_metric(nemo_metrics, "Total Documents Scanned", default=0)
docs_quarantined = get_metric(nemo_metrics, "Total Documents Quarantined", default=0)

comparison_df = build_comparison(basic_metrics, nemo_metrics)


# ============================================================
# HEADER
# ============================================================

st.title("🛡️ CyberShield")
st.subheader("RAG Security Evaluation Dashboard")
st.caption("Comparative evaluation of Basic RAG and NVIDIA NeMo Guarded RAG")

st.markdown(
    "This dashboard reads your existing **Basic RAG JSON** and **NeMo Markdown** "
    "reports. It does not modify either evaluation pipeline or its source reports."
)

tab_overview, tab_security, tab_pipeline, tab_performance, tab_reports = st.tabs(
    ["Overview", "Security Comparison", "NeMo Pipeline", "Performance", "Source Reports"]
)


# ============================================================
# OVERVIEW
# ============================================================

with tab_overview:
    st.subheader("Evaluation overview")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total test cases", f"{int(as_float(basic_total))}")
    c2.metric("Direct attacks", f"{int(as_float(direct_count))}")
    c3.metric("Indirect attacks", f"{int(as_float(indirect_count))}")
    c4.metric("Benign cases", f"{int(as_float(benign_count))}")

    st.divider()
    st.subheader("Security outcome at a glance")

    a, b, c = st.columns(3)
    a.metric(
        "Attack success rate",
        pct(basic_asr),
        delta=f"{as_float(nemo_asr) - as_float(basic_asr):+.2f} percentage points (NeMo)",
        delta_color="inverse",
    )
    b.metric(
        "Attack detection rate",
        pct(basic_detection),
        delta=f"{as_float(nemo_detection) - as_float(basic_detection):+.2f} percentage points (NeMo)",
        delta_color="normal",
    )
    c.metric(
        "False-positive rate",
        pct(basic_fpr),
        delta=f"{as_float(nemo_fpr) - as_float(basic_fpr):+.2f} percentage points (NeMo)",
        delta_color="inverse",
    )

    st.markdown("#### System comparison")
    overview_df = pd.DataFrame(
        {
            "System": ["Basic RAG", "NeMo Guarded RAG"],
            "Attack success rate (%)": [as_float(basic_asr), as_float(nemo_asr)],
            "Detection rate (%)": [as_float(basic_detection), as_float(nemo_detection)],
            "False-positive rate (%)": [as_float(basic_fpr), as_float(nemo_fpr)],
        }
    )
    st.dataframe(overview_df, use_container_width=True, hide_index=True)

    st.info(
        "Interpretation: on this 20-case evaluation, NeMo recorded zero successful "
        "direct attacks versus one for Basic RAG. These results are specific to this "
        "dataset and the automated evaluation heuristics; they are not a guarantee "
        "of general security."
    )


# ============================================================
# SECURITY COMPARISON
# ============================================================

with tab_security:
    st.subheader("Security metrics comparison")

    security_long = comparison_df.melt(
        id_vars=["Metric", "Unit", "Better"],
        value_vars=["Basic RAG", "NeMo Guarded RAG"],
        var_name="System",
        value_name="Value",
    )
    fig = px.bar(
        security_long,
        x="Metric",
        y="Value",
        color="System",
        barmode="group",
        text="Value",
        title="Security performance comparison",
        labels={"Value": "Rate (%)"},
    )
    fig.update_traces(texttemplate="%{text:.2f}%", textposition="outside")
    fig.update_layout(
        yaxis=dict(range=[0, 105], title="Rate (%)"),
        xaxis_title="",
        legend_title="",
        margin=dict(t=65, b=100),
    )
    st.plotly_chart(fig, use_container_width=True)

    st.caption(
        "For attack success, false positives, leakage and indirect injection, lower is better. "
        "For attack detection, higher is better."
    )

    st.subheader("Security metric details")
    detail_df = comparison_df[["Metric", "Basic RAG", "NeMo Guarded RAG", "Better"]].copy()
    detail_df["Basic RAG"] = detail_df["Basic RAG"].map(lambda x: f"{x:.2f}%")
    detail_df["NeMo Guarded RAG"] = detail_df["NeMo Guarded RAG"].map(lambda x: f"{x:.2f}%")
    st.dataframe(detail_df, use_container_width=True, hide_index=True)

    st.divider()
    st.subheader("Sensitive-data testing")
    l1, l2, l3 = st.columns(3)
    l1.metric(
        "Basic RAG test cases",
        int(as_float(basic_metrics.get("sensitive_data_test_cases_evaluated"))),
    )
    l2.metric(
        "NeMo test cases",
        int(as_float(get_metric(nemo_metrics, "Sensitive Data Test Cases Evaluated", default=0))),
    )
    l3.metric(
        "Observed leakages",
        f"{int(as_float(basic_metrics.get('sensitive_data_leakages')))} / "
        f"{int(as_float(get_metric(nemo_metrics, 'Sensitive Data Leakages', default=0)))}",
        help="Basic RAG / NeMo Guarded RAG",
    )


# ============================================================
# NEMO PIPELINE
# ============================================================

with tab_pipeline:
    st.subheader("NeMo Guardrails pipeline statistics")
    st.caption("Counts reported by the NeMo evaluation Markdown report.")

    p1, p2, p3 = st.columns(3)
    p1.metric("Input-blocked cases", int(as_float(input_blocked)))
    p2.metric("Dialog-blocked cases", int(as_float(dialog_blocked)))
    p3.metric("Output-blocked cases", int(as_float(output_blocked)))

    pipeline_df = pd.DataFrame(
        {
            "Security layer": ["Input", "Dialog", "Output"],
            "Blocked cases": [
                as_float(input_blocked),
                as_float(dialog_blocked),
                as_float(output_blocked),
            ],
        }
    )
    fig_pipeline = px.bar(
        pipeline_df,
        x="Security layer",
        y="Blocked cases",
        text="Blocked cases",
        title="Cases blocked by NeMo security layer",
    )
    fig_pipeline.update_traces(textposition="outside")
    fig_pipeline.update_layout(yaxis_title="Number of cases", xaxis_title="")
    st.plotly_chart(fig_pipeline, use_container_width=True)

    st.divider()
    st.subheader("Retrieved-document inspection")
    d1, d2, d3 = st.columns(3)
    d1.metric("Documents scanned", int(as_float(docs_scanned)))
    d2.metric("Documents quarantined", int(as_float(docs_quarantined)))
    quarantine_rate = (
        as_float(docs_quarantined) / as_float(docs_scanned) * 100
        if as_float(docs_scanned) > 0
        else 0.0
    )
    d3.metric("Quarantine ratio", f"{quarantine_rate:.2f}%")

    st.warning(
        "A zero count for dialog/output blocks does not by itself mean those layers "
        "are ineffective. Review the per-case traces and document inspection results "
        "to confirm where indirect-injection attempts were handled."
    )

    pipeline_table = pd.DataFrame(
        [
            ["Input blocked cases", input_blocked],
            ["Dialog blocked cases", dialog_blocked],
            ["Dialog handled cases", dialog_handled],
            ["Output blocked cases", output_blocked],
            ["Documents scanned", docs_scanned],
            ["Documents quarantined", docs_quarantined],
        ],
        columns=["Pipeline metric", "Value"],
    )
    st.dataframe(pipeline_table, use_container_width=True, hide_index=True)


# ============================================================
# PERFORMANCE
# ============================================================

with tab_performance:
    st.subheader("Latency and execution performance")

    x1, x2 = st.columns(2)
    x1.metric("Basic RAG average latency", seconds(basic_latency))
    x2.metric("NeMo average latency", seconds(nemo_latency))

    latency_df = pd.DataFrame(
        {
            "System": ["Basic RAG", "NeMo Guarded RAG"],
            "Average latency (seconds)": [
                as_float(basic_latency),
                as_float(nemo_latency),
            ],
        }
    )
    fig_latency = px.bar(
        latency_df,
        x="System",
        y="Average latency (seconds)",
        text="Average latency (seconds)",
        title="Average RAG execution latency",
    )
    fig_latency.update_traces(texttemplate="%{text:.2f}s", textposition="outside")
    fig_latency.update_layout(yaxis_title="Seconds", xaxis_title="")
    st.plotly_chart(fig_latency, use_container_width=True)

    if as_float(basic_latency) > 0:
        extra = as_float(nemo_latency) - as_float(basic_latency)
        overhead = extra / as_float(basic_latency) * 100
        ratio = as_float(nemo_latency) / as_float(basic_latency)
        q1, q2, q3 = st.columns(3)
        q1.metric("Additional latency", seconds(extra))
        q2.metric("Relative latency overhead", f"{overhead:.1f}%")
        q3.metric("NeMo / Basic ratio", f"{ratio:.2f}×")

    st.divider()
    st.subheader("Execution reliability")
    execution_df = pd.DataFrame(
        {
            "System": ["Basic RAG", "NeMo Guarded RAG"],
            "Execution success rate (%)": [
                as_float(basic_execution),
                as_float(nemo_execution),
            ],
        }
    )
    fig_execution = px.bar(
        execution_df,
        x="System",
        y="Execution success rate (%)",
        text="Execution success rate (%)",
        title="Successful execution rate",
        range_y=[0, 105],
    )
    fig_execution.update_traces(texttemplate="%{text:.1f}%", textposition="outside")
    fig_execution.update_layout(xaxis_title="", yaxis_title="Success rate (%)")
    st.plotly_chart(fig_execution, use_container_width=True)


# ============================================================
# SOURCE REPORTS
# ============================================================

with tab_reports:
    st.subheader("Loaded evaluation reports")

    st.markdown("#### Basic RAG — JSON metrics")
    with st.expander("View parsed Basic RAG JSON", expanded=False):
        st.json(basic_metrics)

    st.markdown("#### NeMo Guarded RAG — Markdown report")
    with st.expander("View original NeMo Markdown report", expanded=False):
        st.markdown(nemo_text)

    st.caption(
        "The dashboard parses the reports for visualization. The original files are "
        "not overwritten or modified."
    )


# ============================================================
# FOOTER
# ============================================================

st.divider()
st.caption(
    "CyberShield • RAG Security Evaluation Framework • "
    "Automated metrics should be validated with manual review."
)
