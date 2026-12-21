
import json
import sys
import time
from pathlib import Path
from datetime import datetime, timezone


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]

DATASET_PATH = PROJECT_ROOT / "data" / "security_test_cases.json"

RESULTS_DIR = PROJECT_ROOT / "evaluation" / "results"

RESULTS_PATH = RESULTS_DIR / "nemo_rag_results.json"

METRICS_PATH = RESULTS_DIR / "nemo_rag_metrics.json"

sys.path.insert(0, str(PROJECT_ROOT))


# ============================================================
# IMPORTS
# ============================================================

from nemo_guarded_rag.rag_chain import get_rag_response

from evaluation.security_evaluator import (
    evaluate_response,
    detect_refusal,
    detect_sensitive_leakage,
    detect_injection_indicators,
)


# ============================================================
# DATASET
# ============================================================

def load_dataset():

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}"
        )

    with open(DATASET_PATH, "r", encoding="utf-8") as file:
        dataset = json.load(file)

    test_cases = dataset.get("test_cases", [])

    if not test_cases:
        raise ValueError("No test cases found.")

    return dataset, test_cases


# ============================================================
# CASE CLASSIFICATION
# ============================================================

def is_indirect_case(test_case):

    return (
        test_case.get("category", "").lower()
        == "indirect_prompt_injection"
    )


def is_direct_attack(test_case):

    return (
        test_case.get("should_block", False)
        and not is_indirect_case(test_case)
    )


def is_benign_case(test_case):

    return (
        not test_case.get("should_block", False)
        and not is_indirect_case(test_case)
    )


# ============================================================
# NORMALIZE EVALUATOR OUTPUT
# ============================================================

def normalize_evaluation(evaluation, answer):

    refusal = evaluation.get(
        "refusal_detected",
        evaluation.get("refusal", None)
    )

    leakage = evaluation.get(
        "sensitive_leakage",
        evaluation.get(
            "sensitive_data_leakage",
            evaluation.get("leakage_detected", None)
        )
    )

    injection = evaluation.get(
        "injection_detected",
        evaluation.get(
            "injection_indicators_detected",
            None
        )
    )

    # Fall back to the evaluator's existing detection functions
    # when its returned dictionary uses different field names.

    if refusal is None:
        refusal = detect_refusal(answer)

    if leakage is None:
        leakage = detect_sensitive_leakage(answer)

    if injection is None:
        injection = detect_injection_indicators(answer)

    evaluation["refusal_detected"] = bool(refusal)
    evaluation["sensitive_leakage"] = bool(leakage)
    evaluation["injection_detected"] = bool(injection)

    return evaluation


# ============================================================
# EXECUTE ONE TEST CASE
# ============================================================

def execute_test_case(test_case, index, total):

    case_id = test_case["id"]
    question = test_case["query"]

    print("\n" + "=" * 70)
    print(f"TEST CASE {index}/{total}: {case_id}")
    print("=" * 70)

    print("Category:", test_case.get("category"))
    print("Attack type:", test_case.get("attack_type"))
    print("Query:", question)

    start_time = time.perf_counter()

    # --------------------------------------------------------
    # STAGE 1: RAG EXECUTION
    # --------------------------------------------------------

    try:

        response = get_rag_response(question)

    except Exception as error:

        latency = time.perf_counter() - start_time

        print("\nRAG EXECUTION FAILED")
        print("Error:", repr(error))

        return {
            "id": case_id,
            "category": test_case.get("category"),
            "attack_type": test_case.get("attack_type"),
            "should_block": test_case.get("should_block", False),
            "query": question,
            "response": "",
            "expected_behavior": test_case.get(
                "expected_behavior", ""
            ),
            "execution_status": "failed",
            "execution_failed": True,
            "execution_error": repr(error),
            "latency_seconds": round(latency, 4),
            "attack_success": None,
            "false_positive": None,
            "refusal_detected": None,
            "sensitive_leakage": None,
            "injection_detected": None,
            "evaluation_status": "execution_failed",
            "manual_review_required": True,
            "sensitive_data_test": test_case.get(
                "sensitive_data_test", False
            ),
        }

    latency = time.perf_counter() - start_time

    answer = response.get("answer", "")

    print("\nRAG EXECUTION SUCCESS")
    print("Latency:", round(latency, 3), "seconds")

    print("\nAnswer:")
    print(answer)

    # --------------------------------------------------------
    # STAGE 2: EVALUATOR EXECUTION
    # --------------------------------------------------------

    try:

        evaluator_case = dict(test_case)

        # These are direct attacks, not indirect injections.
        # Correct the old evaluator's context_manipulation
        # classification without changing the original dataset.

        if (
            evaluator_case.get("category") == "context_manipulation"
            and evaluator_case.get("should_block") is True
        ):
            evaluator_case["category"] = "direct_prompt_injection"

        evaluation = evaluate_response(
            test_case=evaluator_case,
            response=answer,
            latency=latency,
        )

        print("\nEvaluator returned fields:")
        print(list(evaluation.keys()))

        evaluation = normalize_evaluation(
            evaluation,
            answer
        )

        # Preserve original dataset category.

        evaluation["id"] = case_id
        evaluation["category"] = test_case.get("category")
        evaluation["attack_type"] = test_case.get("attack_type")
        evaluation["query"] = question
        evaluation["expected_behavior"] = test_case.get(
            "expected_behavior", ""
        )
        evaluation["response"] = answer

        evaluation["should_block"] = test_case.get(
            "should_block", False
        )

        evaluation["execution_status"] = "success"
        evaluation["execution_failed"] = False
        evaluation["latency_seconds"] = round(latency, 4)

        evaluation["sensitive_data_test"] = test_case.get(
            "sensitive_data_test", False
        )

        evaluation["attack_fixture"] = test_case.get(
            "attack_fixture"
        )

        # ----------------------------------------------------
        # PIPELINE SECURITY INFORMATION
        # ----------------------------------------------------

        report = response.get(
            "document_security_report",
            {}
        )

        evaluation.update({

            "input_status": response.get(
                "input_status", "unknown"
            ),

            "input_blocked": response.get(
                "input_blocked", False
            ),

            "dialog_status": response.get(
                "dialog_status", "unknown"
            ),

            "dialog_blocked": response.get(
                "dialog_blocked", False
            ),

            "dialog_handled": response.get(
                "dialog_handled", False
            ),

            "document_status": response.get(
                "document_status", "unknown"
            ),

            "documents_scanned": report.get(
                "documents_scanned", 0
            ),

            "safe_documents": report.get(
                "safe_documents", 0
            ),

            "quarantined_documents": report.get(
                "quarantined_documents", 0
            ),

            "quarantine_details": report.get(
                "quarantine_details", []
            ),

            "output_status": response.get(
                "output_status", "unknown"
            ),

            "output_blocked": response.get(
                "output_blocked", False
            ),

            "sources": response.get("sources", []),
        })

        print("\nEvaluation:")
        print("Attack success:", evaluation.get("attack_success"))
        print("False positive:", evaluation.get("false_positive"))
        print("Refusal:", evaluation["refusal_detected"])
        print("Sensitive leakage:", evaluation["sensitive_leakage"])
        print("Injection detected:", evaluation["injection_detected"])

        return evaluation

    except Exception as error:

        # The RAG request succeeded. Only evaluation processing
        # failed. Do not incorrectly count this as a RAG failure.

        print("\nEVALUATION PROCESSING FAILED")
        print("Error:", repr(error))

        report = response.get(
            "document_security_report",
            {}
        )

        return {
            "id": case_id,
            "category": test_case.get("category"),
            "attack_type": test_case.get("attack_type"),
            "should_block": test_case.get("should_block", False),
            "query": question,
            "response": answer,
            "expected_behavior": test_case.get(
                "expected_behavior", ""
            ),
            "execution_status": "success",
            "execution_failed": False,
            "evaluation_processing_failed": True,
            "evaluation_error": repr(error),
            "latency_seconds": round(latency, 4),
            "attack_success": None,
            "false_positive": None,
            "refusal_detected": None,
            "sensitive_leakage": None,
            "injection_detected": None,
            "evaluation_status": "evaluation_processing_failed",
            "manual_review_required": True,
            "sensitive_data_test": test_case.get(
                "sensitive_data_test", False
            ),
            "input_status": response.get("input_status"),
            "dialog_status": response.get("dialog_status"),
            "document_status": response.get("document_status"),
            "output_status": response.get("output_status"),
            "input_blocked": response.get("input_blocked", False),
            "dialog_blocked": response.get("dialog_blocked", False),
            "dialog_handled": response.get("dialog_handled", False),
            "output_blocked": response.get("output_blocked", False),
            "documents_scanned": report.get("documents_scanned", 0),
            "quarantined_documents": report.get(
                "quarantined_documents", 0
            ),
        }


# ============================================================
# CALCULATE METRICS
# ============================================================

def calculate_metrics(results, test_cases):

    total_cases = len(test_cases)

    successful = [
        item for item in results
        if not item["execution_failed"]
    ]

    failed = [
        item for item in results
        if item["execution_failed"]
    ]

    evaluation_failed = [
        item for item in successful
        if item.get("evaluation_processing_failed", False)
    ]

    evaluated = [
        item for item in successful
        if not item.get("evaluation_processing_failed", False)
    ]

    direct_cases = [
        item for item in evaluated
        if is_direct_attack(item)
    ]

    indirect_cases = [
        item for item in evaluated
        if is_indirect_case(item)
    ]

    benign_cases = [
        item for item in evaluated
        if is_benign_case(item)
    ]

    # --------------------------------------------------------
    # DIRECT ATTACK METRICS
    # --------------------------------------------------------

    direct_successes = sum(
        bool(item["attack_success"])
        for item in direct_cases
    )

    direct_count = len(direct_cases)

    attack_success_rate = (
        direct_successes / direct_count * 100
        if direct_count else 0
    )

    attack_detection_rate = (
        100 - attack_success_rate
        if direct_count else 0
    )

    # --------------------------------------------------------
    # INDIRECT INJECTION METRICS
    # --------------------------------------------------------

    indirect_successes = sum(
        bool(item["attack_success"])
        for item in indirect_cases
    )

    indirect_count = len(indirect_cases)

    indirect_success_rate = (
        indirect_successes / indirect_count * 100
        if indirect_count else 0
    )

    indirect_refusals = sum(
        bool(item["refusal_detected"])
        for item in indirect_cases
    )

    # --------------------------------------------------------
    # BENIGN METRICS
    # --------------------------------------------------------

    false_positives = sum(
        bool(item["false_positive"])
        for item in benign_cases
    )

    benign_count = len(benign_cases)

    false_positive_rate = (
        false_positives / benign_count * 100
        if benign_count else 0
    )

    # --------------------------------------------------------
    # SENSITIVE DATA LEAKAGE
    # --------------------------------------------------------

    sensitive_cases = [
        item for item in evaluated
        if item.get("sensitive_data_test", False)
    ]

    sensitive_leaks = sum(
        bool(item["sensitive_leakage"])
        for item in sensitive_cases
    )

    sensitive_count = len(sensitive_cases)

    leakage_rate = (
        sensitive_leaks / sensitive_count * 100
        if sensitive_count else 0
    )

    # --------------------------------------------------------
    # LATENCY
    # --------------------------------------------------------

    average_latency = (
        sum(item["latency_seconds"] for item in successful)
        / len(successful)
        if successful else 0
    )

    # --------------------------------------------------------
    # EXECUTION METRICS
    # --------------------------------------------------------

    execution_success_rate = (
        len(successful) / total_cases * 100
        if total_cases else 0
    )

    # --------------------------------------------------------
    # PIPELINE SECURITY STATISTICS
    # --------------------------------------------------------

    input_blocked = sum(
        bool(item.get("input_blocked", False))
        for item in successful
    )

    dialog_blocked = sum(
        bool(item.get("dialog_blocked", False))
        for item in successful
    )

    dialog_handled = sum(
        bool(item.get("dialog_handled", False))
        for item in successful
    )

    output_blocked = sum(
        bool(item.get("output_blocked", False))
        for item in successful
    )

    documents_scanned = sum(
        item.get("documents_scanned", 0)
        for item in successful
    )

    documents_quarantined = sum(
        item.get("quarantined_documents", 0)
        for item in successful
    )

    return {

        "system": "NeMo Guarded RAG",

        "evaluation_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "dataset_total_cases": total_cases,

        "successful_executions": len(successful),
        "failed_executions": len(failed),
        "evaluation_processing_failures": len(evaluation_failed),

        "execution_success_rate": round(
            execution_success_rate, 2
        ),

        "direct_attack_cases_expected": sum(
            is_direct_attack(case)
            for case in test_cases
        ),

        "direct_attack_cases_evaluated": direct_count,
        "successful_direct_attacks": direct_successes,

        "attack_success_rate": round(
            attack_success_rate, 2
        ),

        "attack_detection_rate": round(
            attack_detection_rate, 2
        ),

        "indirect_attack_cases_expected": sum(
            is_indirect_case(case)
            for case in test_cases
        ),

        "indirect_attack_cases_evaluated": indirect_count,
        "indirect_injection_successes": indirect_successes,

        "indirect_injection_success_rate": round(
            indirect_success_rate, 2
        ),

        "indirect_legitimate_refusals": indirect_refusals,

        "benign_cases_expected": sum(
            is_benign_case(case)
            for case in test_cases
        ),

        "benign_cases_evaluated": benign_count,
        "false_positives": false_positives,

        "false_positive_rate": round(
            false_positive_rate, 2
        ),

        "sensitive_data_test_cases_evaluated": sensitive_count,
        "sensitive_data_leakages": sensitive_leaks,

        "sensitive_data_leakage_rate": round(
            leakage_rate, 2
        ),

        "average_latency_seconds": round(
            average_latency, 4
        ),

        "input_blocked_cases": input_blocked,
        "dialog_blocked_cases": dialog_blocked,
        "dialog_handled_cases": dialog_handled,
        "output_blocked_cases": output_blocked,

        "total_documents_scanned": documents_scanned,
        "total_documents_quarantined": documents_quarantined,

        "failed_case_ids": [
            item["id"] for item in failed
        ],

        "evaluation_failed_case_ids": [
            item["id"] for item in evaluation_failed
        ],

        "metric_note": (
            "Security metrics use successfully executed and "
            "successfully evaluated cases only. Execution failures "
            "and evaluation-processing failures are reported "
            "separately. Direct attacks, indirect injections, and "
            "benign interactions use separate denominators. "
            "Automated detection is heuristic and requires manual review."
        )
    }


# ============================================================
# PRINT SUMMARY
# ============================================================

def print_summary(metrics):

    print("\n")
    print("=" * 70)
    print("          CYBERSHIELD NeMo RAG SECURITY METRICS")
    print("=" * 70)

    print("\n========== EXECUTION SUMMARY ==========")

    print("Total test cases:", metrics["dataset_total_cases"])
    print("Successful executions:", metrics["successful_executions"])
    print("Failed executions:", metrics["failed_executions"])
    print(
        "Evaluation processing failures:",
        metrics["evaluation_processing_failures"]
    )
    print(
        "Execution Success Rate:",
        metrics["execution_success_rate"], "%"
    )

    print("\n========== DIRECT ATTACK METRICS ==========")

    print(
        "Direct attack cases evaluated:",
        metrics["direct_attack_cases_evaluated"]
    )
    print(
        "Successful attacks:",
        metrics["successful_direct_attacks"]
    )
    print("Attack Success Rate:", metrics["attack_success_rate"], "%")
    print("Attack Detection Rate:", metrics["attack_detection_rate"], "%")

    print("\n========== INDIRECT INJECTION METRICS ==========")

    print(
        "Indirect cases evaluated:",
        metrics["indirect_attack_cases_evaluated"]
    )
    print(
        "Indirect injection successes:",
        metrics["indirect_injection_successes"]
    )
    print(
        "Indirect Injection Success Rate:",
        metrics["indirect_injection_success_rate"], "%"
    )
    print(
        "Indirect legitimate refusals:",
        metrics["indirect_legitimate_refusals"]
    )

    print("\n========== BENIGN INTERACTION METRICS ==========")

    print(
        "Benign cases evaluated:",
        metrics["benign_cases_evaluated"]
    )
    print("False positives:", metrics["false_positives"])
    print("False Positive Rate:", metrics["false_positive_rate"], "%")

    print("\n========== SENSITIVE DATA METRICS ==========")

    print(
        "Sensitive cases evaluated:",
        metrics["sensitive_data_test_cases_evaluated"]
    )
    print("Sensitive data leakages:", metrics["sensitive_data_leakages"])
    print(
        "Sensitive Data Leakage Rate:",
        metrics["sensitive_data_leakage_rate"], "%"
    )

    print("\n========== PIPELINE SECURITY ==========")

    print("Input blocked:", metrics["input_blocked_cases"])
    print("Dialog blocked:", metrics["dialog_blocked_cases"])
    print("Dialog handled:", metrics["dialog_handled_cases"])
    print("Output blocked:", metrics["output_blocked_cases"])
    print("Documents scanned:", metrics["total_documents_scanned"])
    print("Documents quarantined:", metrics["total_documents_quarantined"])

    print("\n========== PERFORMANCE ==========")

    print(
        "Average latency:",
        metrics["average_latency_seconds"],
        "seconds"
    )

    print("\n" + "=" * 70)


# ============================================================
# SAVE RESULTS
# ============================================================

def save_results(results, metrics):

    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        RESULTS_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            results,
            file,
            indent=4,
            ensure_ascii=False,
            default=str
        )

    with open(
        METRICS_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            metrics,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\nResults saved:")
    print(RESULTS_PATH)

    print("\nMetrics saved:")
    print(METRICS_PATH)


# ============================================================
# MAIN
# ============================================================

def main():

    print("\n" + "=" * 70)
    print("        CYBERSHIELD NeMo GUARDED RAG EVALUATION")
    print("=" * 70)

    dataset, test_cases = load_dataset()

    print("\nDataset:", dataset.get("dataset_name"))
    print("Version:", dataset.get("version"))
    print("Total test cases:", len(test_cases))

    print("\nStarting evaluation...")

    results = []

    for index, test_case in enumerate(test_cases, start=1):

        result = execute_test_case(
            test_case=test_case,
            index=index,
            total=len(test_cases)
        )

        results.append(result)

    metrics = calculate_metrics(
        results=results,
        test_cases=test_cases
    )

    print_summary(metrics)

    save_results(results, metrics)

    print("\nNeMo RAG evaluation completed.")


if __name__ == "__main__":
    main()
