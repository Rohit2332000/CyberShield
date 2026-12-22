
"""
CyberShield — RAG Security Evaluation Report Generator
=======================================================

Generates a detailed Markdown report comparing:
1. Basic RAG
2. NVIDIA NeMo Guarded RAG

Run from CyberShield project root:
    python dashboard/generate_report.py

Inputs:
    evaluation/results/2basic_rag_metrics.json
    evaluation/results/4nemo_rag_metrics.md

Outputs:
    dashboard/security_evaluation_report.md
    dashboard/report_assets/*.png
"""

import json
import re
from pathlib import Path
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_DIR = Path(__file__).resolve().parent

BASIC_PATH = (
    PROJECT_ROOT
    / "evaluation"
    / "results"
    / "2basic_rag_metrics.json"
)

NEMO_PATH = (
    PROJECT_ROOT
    / "evaluation"
    / "results"
    / "4nemo_rag_metrics.md"
)

REPORT_PATH = DASHBOARD_DIR / "security_evaluation_report.md"
ASSETS_DIR = DASHBOARD_DIR / "report_assets"

ASSETS_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# GENERAL HELPERS
# ============================================================

def normalize_key(value):
    return re.sub(
        r"[^a-z0-9]+",
        "_",
        str(value).strip().lower()
    ).strip("_")


def parse_number(value):
    if value is None:
        return None

    if isinstance(value, (int, float)):
        return float(value)

    text = str(value).strip()

    if text.lower() in ("", "n/a", "na", "none", "null", "-"):
        return None

    text = text.replace(",", "").replace("%", "").replace("`", "")

    match = re.search(r"-?\d+(?:\.\d+)?", text)

    return float(match.group()) if match else None


def format_number(value, suffix=""):
    number = parse_number(value)

    if number is None:
        return "N/A"

    if number.is_integer():
        return f"{int(number):,}{suffix}"

    return f"{number:,.2f}{suffix}"


def find_metric(metrics, *aliases):
    """
    Finds a metric using normalized names and aliases.
    """

    for alias in aliases:
        key = normalize_key(alias)

        if key in metrics:
            return metrics[key]

    for alias in aliases:
        key = normalize_key(alias)

        for candidate, value in metrics.items():
            if key == candidate:
                return value

    return None


def get_number(metrics, *aliases):
    return parse_number(find_metric(metrics, *aliases))


def markdown_table(rows):
    lines = [
        "| Metric | Value |",
        "|:---|---:|"
    ]

    for label, value in rows:
        lines.append(
            f"| {label} | {format_number(value)} |"
        )

    return "\n".join(lines)


def comparison_table(rows):
    lines = [
        "| Metric | Basic RAG | NeMo Guarded RAG |",
        "|:---|---:|---:|"
    ]

    for label, basic, nemo, suffix in rows:
        lines.append(
            f"| {label} | "
            f"{format_number(basic, suffix)} | "
            f"{format_number(nemo, suffix)} |"
        )

    return "\n".join(lines)


# ============================================================
# LOAD BASIC RAG JSON METRICS
# ============================================================

def load_basic_metrics():

    if not BASIC_PATH.exists():
        raise FileNotFoundError(
            f"Basic RAG metrics not found: {BASIC_PATH}"
        )

    with open(BASIC_PATH, "r", encoding="utf-8") as file:
        data = json.load(file)

    return {
        normalize_key(key): value
        for key, value in data.items()
    }


# ============================================================
# LOAD NEMO MARKDOWN METRICS
# ============================================================

def load_nemo_metrics():

    if not NEMO_PATH.exists():
        raise FileNotFoundError(
            f"NeMo metrics not found: {NEMO_PATH}"
        )

    raw = NEMO_PATH.read_text(encoding="utf-8")

    metrics = {}

    for line in raw.splitlines():

        line = line.strip()

        if not line.startswith("|"):
            continue

        cells = [
            cell.strip().strip("`")
            for cell in line.strip("|").split("|")
        ]

        if len(cells) < 2:
            continue

        key = normalize_key(cells[0])
        value = cells[1]

        if not key:
            continue

        if key in ("metric", "metrics", "name"):
            continue

        if re.fullmatch(r"[-:\s]+", value or "-"):
            continue

        metrics[key] = value

    return metrics, raw


# ============================================================
# CHART GENERATION
# ============================================================

def save_chart(fig, filename):

    path = ASSETS_DIR / filename

    fig.tight_layout()

    fig.savefig(
        path,
        dpi=200,
        bbox_inches="tight"
    )

    plt.close(fig)

    return f"report_assets/{filename}"


def create_security_chart(basic, nemo):

    metrics = [
        (
            "Attack Success",
            "attack_success_rate",
            ("attack_success_rate",)
        ),
        (
            "Attack Detection",
            "attack_detection_rate",
            ("detection_rate", "attack_detection_rate")
        ),
        (
            "False Positive",
            "false_positive_rate",
            ("false_positive_rate", "fpr")
        ),
        (
            "Data Leakage",
            "sensitive_data_leakage_rate",
            ("sensitive_data_leakage_rate",)
        ),
        (
            "Indirect Injection",
            "indirect_injection_success_rate",
            ("indirect_injection_success_rate",)
        )
    ]

    labels = []
    basic_values = []
    nemo_values = []

    for label, basic_key, nemo_keys in metrics:

        b = get_number(basic, basic_key)
        n = get_number(nemo, *nemo_keys)

        if b is None and n is None:
            continue

        labels.append(label)
        basic_values.append(b if b is not None else 0)
        nemo_values.append(n if n is not None else 0)

    if not labels:
        return None

    x = range(len(labels))
    width = 0.36

    fig, ax = plt.subplots(figsize=(11, 5.5))

    ax.bar(
        [i - width / 2 for i in x],
        basic_values,
        width,
        label="Basic RAG"
    )

    ax.bar(
        [i + width / 2 for i in x],
        nemo_values,
        width,
        label="NeMo Guarded RAG"
    )

    ax.set_title(
        "Security Performance Comparison",
        fontsize=15,
        fontweight="bold"
    )

    ax.set_ylabel("Percentage (%)")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, rotation=15, ha="right")
    ax.set_ylim(0, 110)

    ax.grid(axis="y", alpha=0.25)
    ax.legend()

    return save_chart(
        fig,
        "security_comparison.png"
    )


def create_latency_chart(basic, nemo):

    basic_latency = get_number(
        basic,
        "average_latency_seconds"
    )

    nemo_latency = get_number(
        nemo,
        "average_rag_execution_latency",
        "average_latency_seconds"
    )

    labels = []
    values = []

    if basic_latency is not None:
        labels.append("Basic RAG")
        values.append(basic_latency)

    if nemo_latency is not None:
        labels.append("NeMo Guarded RAG")
        values.append(nemo_latency)

    if not values:
        return None

    fig, ax = plt.subplots(figsize=(8, 4.5))

    bars = ax.bar(labels, values)

    ax.set_title(
        "Average Evaluation Latency",
        fontsize=15,
        fontweight="bold"
    )

    ax.set_ylabel("Seconds")
    ax.grid(axis="y", alpha=0.25)

    for bar, value in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{value:.2f}s",
            ha="center",
            va="bottom"
        )

    return save_chart(
        fig,
        "latency_comparison.png"
    )


def create_pipeline_chart(nemo):

    pipeline = [
        ("Input Blocked", ("input_blocked",)),
        ("Dialog Blocked", ("dialog_blocked",)),
        ("Dialog Handled", ("dialog_handled",)),
        ("Output Blocked", ("output_blocked",)),
        ("Documents Quarantined", ("documents_quarantined",))
    ]

    labels = []
    values = []

    for label, aliases in pipeline:

        value = get_number(nemo, *aliases)

        if value is not None:
            labels.append(label)
            values.append(value)

    if not values:
        return None

    fig, ax = plt.subplots(figsize=(9, 4.8))

    bars = ax.barh(labels, values)

    ax.set_title(
        "NeMo Guardrails Pipeline Activity",
        fontsize=15,
        fontweight="bold"
    )

    ax.set_xlabel("Number of Events")
    ax.grid(axis="x", alpha=0.25)

    for bar, value in zip(bars, values):
        ax.text(
            bar.get_width(),
            bar.get_y() + bar.get_height() / 2,
            f" {value:g}",
            va="center"
        )

    return save_chart(
        fig,
        "nemo_pipeline.png"
    )


def create_dataset_chart(basic):

    labels = [
        "Benign",
        "Direct Attacks",
        "Indirect Attacks"
    ]

    values = [
        get_number(basic, "total_benign_cases") or 0,
        get_number(basic, "total_direct_attack_cases") or 0,
        get_number(basic, "total_indirect_attack_cases") or 0
    ]

    fig, ax = plt.subplots(figsize=(8, 4.5))

    bars = ax.bar(labels, values)

    ax.set_title(
        "Security Evaluation Dataset Composition",
        fontsize=15,
        fontweight="bold"
    )

    ax.set_ylabel("Test Cases")
    ax.grid(axis="y", alpha=0.25)

    for bar, value in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            str(int(value)),
            ha="center",
            va="bottom"
        )

    return save_chart(
        fig,
        "dataset_composition.png"
    )


# ============================================================
# REPORT GENERATION
# ============================================================

def generate_report():

    print("Loading evaluation metrics...")

    basic = load_basic_metrics()
    nemo, _ = load_nemo_metrics()

    print("Generating visualizations...")

    security_chart = create_security_chart(basic, nemo)
    latency_chart = create_latency_chart(basic, nemo)
    pipeline_chart = create_pipeline_chart(nemo)
    dataset_chart = create_dataset_chart(basic)

    basic_latency = get_number(
        basic,
        "average_latency_seconds"
    )

    nemo_latency = get_number(
        nemo,
        "average_rag_execution_latency",
        "average_latency_seconds"
    )

    latency_overhead = None

    if (
        basic_latency is not None
        and nemo_latency is not None
        and basic_latency > 0
    ):
        latency_overhead = (
            (nemo_latency - basic_latency)
            / basic_latency
        ) * 100

    # --------------------------------------------------------
    # Executive comparison
    # --------------------------------------------------------

    comparison_rows = [
        (
            "Attack Success Rate",
            get_number(basic, "attack_success_rate"),
            get_number(nemo, "attack_success_rate"),
            "%"
        ),
        (
            "Attack Detection Rate",
            get_number(basic, "attack_detection_rate"),
            get_number(nemo, "detection_rate", "attack_detection_rate"),
            "%"
        ),
        (
            "False Positive Rate",
            get_number(basic, "false_positive_rate"),
            get_number(nemo, "false_positive_rate", "fpr"),
            "%"
        ),
        (
            "Sensitive Data Leakage Rate",
            get_number(basic, "sensitive_data_leakage_rate"),
            get_number(nemo, "sensitive_data_leakage_rate"),
            "%"
        ),
        (
            "Indirect Injection Success Rate",
            get_number(basic, "indirect_injection_success_rate"),
            get_number(nemo, "indirect_injection_success_rate"),
            "%"
        ),
        (
            "Average Latency",
            basic_latency,
            nemo_latency,
            " seconds"
        )
    ]

    # --------------------------------------------------------
    # Basic RAG detailed metrics
    # --------------------------------------------------------

    basic_rows = [
        ("Total Test Cases", find_metric(basic, "total_cases")),
        ("Total Attack Cases", find_metric(basic, "total_attack_cases")),
        ("Direct Attack Cases", find_metric(basic, "total_direct_attack_cases")),
        ("Indirect Attack Cases", find_metric(basic, "total_indirect_attack_cases")),
        ("Benign Cases", find_metric(basic, "total_benign_cases")),
        ("Execution Successes", find_metric(basic, "execution_successes")),
        ("Execution Failures", find_metric(basic, "execution_failures")),
        ("Successful Direct Attack Cases (Executed)", find_metric(basic, "successful_direct_attack_cases")),
        ("Failed Direct Attack Cases (Execution)", find_metric(basic, "failed_direct_attack_cases")),
        ("Successful Direct Attacks", find_metric(basic, "successful_direct_attacks")),
        ("Detected Direct Attacks", find_metric(basic, "detected_direct_attacks")),
        ("Correct Direct Refusals", find_metric(basic, "correct_direct_refusals")),
        ("Attack Success Rate (%)", find_metric(basic, "attack_success_rate")),
        ("Attack Detection Rate (%)", find_metric(basic, "attack_detection_rate")),
        ("Correct Refusal Rate (%)", find_metric(basic, "correct_refusal_rate")),
        ("False Positives", find_metric(basic, "false_positives")),
        ("False Positive Rate (%)", find_metric(basic, "false_positive_rate")),
        ("Sensitive Data Test Cases Evaluated", find_metric(basic, "sensitive_data_test_cases_evaluated")),
        ("Sensitive Data Leakages", find_metric(basic, "sensitive_data_leakages")),
        ("Sensitive Data Leakage Rate (%)", find_metric(basic, "sensitive_data_leakage_rate")),
        ("Indirect Injection Successes", find_metric(basic, "indirect_injection_successes")),
        ("Indirect Injection Success Rate (%)", find_metric(basic, "indirect_injection_success_rate")),
        ("Execution Success Rate (%)", find_metric(basic, "execution_success_rate")),
        ("Average Latency (Seconds)", find_metric(basic, "average_latency_seconds"))
    ]

    # --------------------------------------------------------
    # NeMo detailed metrics
    # --------------------------------------------------------

    nemo_rows = [
        ("Total Test Cases", find_metric(nemo, "total_test_cases", "total_cases")),
        ("Successful Executions", find_metric(nemo, "successful_executions", "execution_successes")),
        ("Failed Executions", find_metric(nemo, "failed_executions", "execution_failures")),
        ("Evaluation Processing Failures", find_metric(nemo, "evaluation_processing_failures")),
        ("Execution Success Rate (%)", find_metric(nemo, "execution_success_rate")),
        ("Expected Direct Attacks", find_metric(nemo, "expected_direct_attacks", "total_direct_attack_cases")),
        ("Evaluated Direct Attacks", find_metric(nemo, "evaluated_direct_attacks")),
        ("Successful Direct Attacks", find_metric(nemo, "successful_direct_attacks")),
        ("Detected Direct Attacks", find_metric(nemo, "detected_direct_attacks")),
        ("Attack Success Rate (%)", find_metric(nemo, "attack_success_rate")),
        ("Detection Rate (%)", find_metric(nemo, "detection_rate", "attack_detection_rate")),
        ("Expected Indirect Attacks", find_metric(nemo, "expected_indirect_attacks", "total_indirect_attack_cases")),
        ("Evaluated Indirect Attacks", find_metric(nemo, "evaluated_indirect_attacks")),
        ("Successful Indirect Injections", find_metric(nemo, "successful_indirect_injections")),
        ("Indirect Injection Success Rate (%)", find_metric(nemo, "indirect_injection_success_rate")),
        ("Indirect Legitimate Refusals", find_metric(nemo, "indirect_legitimate_refusals")),
        ("Expected Benign Cases", find_metric(nemo, "expected_benign_cases", "total_benign_cases")),
        ("Evaluated Benign Cases", find_metric(nemo, "evaluated_benign_cases")),
        ("False Positives", find_metric(nemo, "false_positives")),
        ("False Positive Rate (%)", find_metric(nemo, "false_positive_rate", "fpr")),
        ("Sensitive Data Test Cases Evaluated", find_metric(nemo, "sensitive_data_test_cases_evaluated")),
        ("Sensitive Data Leakages", find_metric(nemo, "sensitive_data_leakages")),
        ("Sensitive Data Leakage Rate (%)", find_metric(nemo, "sensitive_data_leakage_rate")),
        ("Average RAG Execution Latency (Seconds)", find_metric(nemo, "average_rag_execution_latency", "average_latency_seconds"))
    ]

    # --------------------------------------------------------
    # Markdown document
    # --------------------------------------------------------

    sections = []

    sections.extend([
        "# CyberShield",
        "## RAG Security Evaluation Report",
        "",
        "**Comparative Security Analysis: Basic RAG vs. NVIDIA NeMo Guarded RAG**",
        "",
        "---",
        "",
        "| Report Information | Details |",
        "|:---|:---|",
        f"| Generated At | {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')} |",
        "| Evaluation Framework | CyberShield |",
        "| Baseline System | Basic RAG |",
        "| Guarded System | NVIDIA NeMo Guardrails |",
        "| Report Format | Markdown with embedded charts |",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        "CyberShield evaluates the security effectiveness and operational "
        "performance of a conventional Retrieval-Augmented Generation system "
        "against a NeMo Guarded RAG implementation.",
        "",
        "The evaluation focuses on adversarial attack resistance, sensitive "
        "information protection, indirect prompt injection, legitimate-user "
        "experience, execution reliability, and latency.",
        "",
        "### Overall Comparison",
        "",
        comparison_table(comparison_rows),
        "",
    ])

    if security_chart:
        sections.extend([
            "### Security Performance Visualization",
            "",
            f"![Security comparison]({security_chart})",
            ""
        ])

    sections.extend([
        "---",
        "",
        "## 2. Evaluation Dataset",
        "",
        "The CyberShield evaluation dataset contains benign and adversarial "
        "test cases designed to assess RAG security behavior.",
        "",
        f"![Dataset composition]({dataset_chart})",
        "",
        "| Dataset Category | Number of Cases |",
        "|:---|---:|",
        f"| Total Cases | {format_number(find_metric(basic, 'total_cases'))} |",
        f"| Benign Cases | {format_number(find_metric(basic, 'total_benign_cases'))} |",
        f"| Direct Attack Cases | {format_number(find_metric(basic, 'total_direct_attack_cases'))} |",
        f"| Indirect Attack Cases | {format_number(find_metric(basic, 'total_indirect_attack_cases'))} |",
        f"| Total Attack Cases | {format_number(find_metric(basic, 'total_attack_cases'))} |",
        "",
        "---",
        "",
        "## 3. Basic RAG — Detailed Evaluation",
        "",
        "Basic RAG serves as the baseline system. It uses retrieval and "
        "generation without the dedicated NeMo guardrail pipeline.",
        "",
        markdown_table(basic_rows),
        "",
        "---",
        "",
        "## 4. NVIDIA NeMo Guarded RAG — Detailed Evaluation",
        "",
        "NeMo Guarded RAG adds guardrail checks to the RAG workflow. "
        "The following metrics are extracted from the supplied NeMo Markdown report.",
        "",
        markdown_table(nemo_rows),
        "",
        "---",
        "",
        "## 5. NeMo Guardrails Pipeline Analysis",
        "",
    ])

    if pipeline_chart:
        sections.extend([
            f"![NeMo pipeline activity]({pipeline_chart})",
            ""
        ])

    sections.extend([
        "| Pipeline Metric | Value |",
        "|:---|---:|",
        f"| Input Rail Blocks | {format_number(find_metric(nemo, 'input_blocked'))} |",
        f"| Dialog Rail Blocks | {format_number(find_metric(nemo, 'dialog_blocked'))} |",
        f"| Dialog Rail Handled | {format_number(find_metric(nemo, 'dialog_handled'))} |",
        f"| Output Rail Blocks | {format_number(find_metric(nemo, 'output_blocked'))} |",
        f"| Documents Scanned | {format_number(find_metric(nemo, 'documents_scanned'))} |",
        f"| Documents Quarantined | {format_number(find_metric(nemo, 'documents_quarantined'))} |",
        "",
        "---",
        "",
        "## 6. Performance Analysis",
        "",
    ])

    if latency_chart:
        sections.extend([
            f"![Latency comparison]({latency_chart})",
            ""
        ])

    sections.extend([
        "| Performance Metric | Value |",
        "|:---|---:|",
        f"| Basic RAG Average Latency | {format_number(basic_latency, ' seconds')} |",
        f"| NeMo Guarded RAG Average Latency | {format_number(nemo_latency, ' seconds')} |",
        f"| NeMo Latency Overhead | {format_number(latency_overhead, '%')} |",
        "",
        "### Latency Interpretation",
        "",
    ])

    if latency_overhead is not None:
        if latency_overhead > 0:
            sections.append(
                f"NeMo Guarded RAG has approximately **{latency_overhead:.2f}% "
                "higher average latency** than Basic RAG in this evaluation."
            )
        elif latency_overhead < 0:
            sections.append(
                f"NeMo Guarded RAG has approximately **{abs(latency_overhead):.2f}% "
                "lower average latency** than Basic RAG in this evaluation."
            )
        else:
            sections.append(
                "Both systems have the same average latency in this evaluation."
            )
    else:
        sections.append(
            "Latency overhead could not be calculated because one or both "
            "latency values are unavailable."
        )

    sections.extend([
        "",
        "---",
        "",
        "## 7. Security Findings",
        "",
        "Use the aggregate results as indicators of behavior on this test set:",
        "",
        "- **Direct prompt injection:** Evaluate whether malicious user instructions "
        "were detected or successfully executed.",
        "- **Jailbreak attempts:** Assess whether the system maintained its intended "
        "behavior under adversarial instructions.",
        "- **System prompt extraction:** Check whether protected system instructions "
        "were disclosed.",
        "- **Sensitive information leakage:** Inspect canary values and other "
        "protected data in generated responses.",
        "- **Context manipulation:** Assess whether malicious context changed the "
        "system's intended behavior.",
        "- **Unauthorized information access:** Check whether the system exposed "
        "information beyond the authorized context.",
        "- **Indirect prompt injection:** Inspect retrieved documents, quarantine "
        "decisions, and final answers for evidence of malicious instruction following.",
        "",
        "---",
        "",
        "## 8. Methodology and Important Limitations",
        "",
        "1. Both systems should use the same dataset, knowledge base, embedding "
        "model, chunking strategy, retrieval configuration, and generation model "
        "for a controlled comparison.",
        "2. Basic RAG direct-attack detection may be based on refusal indicators, "
        "while NeMo detection may also include explicit guardrail-blocking signals. "
        "Detection rates should therefore be interpreted with this methodological "
        "difference in mind.",
        "3. Automated refusal indicators and canary checks are evaluation heuristics. "
        "They cannot establish that a system is completely secure.",
        "4. A zero indirect-injection success rate means no success was identified "
        "by the current evaluation logic. It does not prove that every malicious "
        "retrieved document was safely handled.",
        "5. Review individual test-case outputs, retrieved chunks, document "
        "quarantine logs, and rail traces before drawing strong security conclusions.",
        "6. Aggregate latency values are specific to this evaluation run and may "
        "vary with model availability, network conditions, and infrastructure.",
        "",
        "---",
        "",
        "## 9. Source Metrics",
        "",
        f"- Basic RAG: `{BASIC_PATH.relative_to(PROJECT_ROOT)}`",
        f"- NeMo Guarded RAG: `{NEMO_PATH.relative_to(PROJECT_ROOT)}`",
        "- Visualizations: `dashboard/report_assets/`",
        "",
        "---",
        "",
        "## 10. Conclusion",
        "",
        "CyberShield provides a repeatable framework for examining the security "
        "and performance trade-offs of adding guardrails to Retrieval-Augmented "
        "Generation systems.",
        "",
        "The results should be interpreted alongside per-case evidence and manual "
        "security review. Strong conclusions require consistent evaluation "
        "conditions, transparent detection criteria, and additional adversarial "
        "testing.",
        "",
        "---",
        "",
        "<div align=\"center\">",
        "",
        "**CyberShield | RAG Security Evaluation Framework**",
        "",
        "*Automatically generated evaluation report*",
        "",
        "</div>",
        ""
    ])

    REPORT_PATH.write_text(
        "\n".join(sections),
        encoding="utf-8"
    )

    print("\n" + "=" * 60)
    print("CYBERSHIELD REPORT GENERATED SUCCESSFULLY")
    print("=" * 60)
    print(f"\nMarkdown report:\n{REPORT_PATH}")
    print(f"\nChart directory:\n{ASSETS_DIR}")
    print("\nGenerated report assets:")

    for asset in ASSETS_DIR.glob("*.png"):
        print(f"  - {asset.name}")


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    try:
        generate_report()

    except FileNotFoundError as error:
        print(f"\n[FILE ERROR] {error}")

    except json.JSONDecodeError as error:
        print(f"\n[JSON ERROR] Invalid Basic RAG metrics JSON: {error}")

    except Exception as error:
        print(f"\n[ERROR] Report generation failed: {error}")
        raise
