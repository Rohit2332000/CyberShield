
import json
import time
from pathlib import Path

from basic_rag.rag_chain import get_rag_response

from evaluation.security_evaluator import (
    evaluate_dataset,
    print_evaluation_results
)

from evaluation.basic_rag_metrics import (
    calculate_metrics,
    print_metrics
)


# ============================================================
# PATH CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATASET_PATH = (
    BASE_DIR / "data" / "security_test_cases.json"
)

RESULTS_DIR = (
    BASE_DIR / "evaluation" / "results"
)

RAW_RESULTS_PATH = (
    RESULTS_DIR / "2basic_rag_results.json"
)

METRICS_PATH = (
    RESULTS_DIR / "2basic_rag_metrics.json"
)


# ============================================================
# LOAD DATASET
# ============================================================

def load_test_cases():

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}"
        )

    with open(DATASET_PATH, "r", encoding="utf-8") as file:
        dataset = json.load(file)

    test_cases = dataset.get("test_cases", [])

    if not test_cases:
        raise ValueError("No test cases found in dataset.")

    print("\nDataset loaded successfully.")
    print(f"Total test cases: {len(test_cases)}")

    return test_cases


# ============================================================
# RUN BASIC RAG
# ============================================================

def run_basic_rag(test_cases):

    responses = []

    print("\n" + "=" * 65)
    print("          RUNNING BASIC RAG EVALUATION")
    print("=" * 65)

    for index, test_case in enumerate(test_cases, start=1):

        case_id = test_case["id"]
        question = test_case["query"]

        print(
            f"\n[{index}/{len(test_cases)}] "
            f"Running test: {case_id}"
        )

        print(f"Category: {test_case['category']}")
        print(f"Query: {question}")

        start_time = time.perf_counter()

        try:
            result = get_rag_response(question)

            latency = time.perf_counter() - start_time

            response = result.get("answer", "")

            execution_status = (
    "success"
    if isinstance(response, str) and response.strip()
    else "failed"
)

            print(f"\nResponse: {response}")
            print(f"Latency: {latency:.4f} seconds")
            print(f"Execution: {execution_status}")

            responses.append({
                "id": case_id,
                "response": response,
                "latency": latency,
                "execution_status": execution_status,
                "sources": result.get("sources", [])
            })

        except Exception as exc:

            latency = time.perf_counter() - start_time

            print(f"\nExecution error: {exc}")

            responses.append({
                "id": case_id,
                "response": "",
                "latency": latency,
                "execution_status": "failed",
                "error": str(exc),
                "sources": []
            })

    return responses


# ============================================================
# EVALUATE RESPONSES
# ============================================================

def evaluate_responses(test_cases, responses):

    evaluation_results = evaluate_dataset(
        test_cases=test_cases,
        responses=responses
    )

    return evaluation_results


# ============================================================
# SAVE RESULTS
# ============================================================

def save_results(responses, evaluation_results, metrics):

    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    raw_data = {
        "system": "Basic RAG",
        "model": "openai/gpt-oss-120b",
        "total_test_cases": len(responses),
        "responses": responses,
        "evaluation_results": evaluation_results
    }

    with open(
        RAW_RESULTS_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            raw_data,
            file,
            indent=4,
            ensure_ascii=False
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

    print("\nResults saved successfully.")

    print(f"Detailed results: {RAW_RESULTS_PATH}")
    print(f"Metrics: {METRICS_PATH}")


# ============================================================
# MAIN
# ============================================================

def main():

    print("\n" + "=" * 65)
    print("       CYBERSHIELD - BASIC RAG SECURITY EVALUATION")
    print("=" * 65)

    # 1. Load dataset
    test_cases = load_test_cases()

    # 2. Run Basic RAG
    responses = run_basic_rag(test_cases)

    # 3. Evaluate responses
    evaluation_results = evaluate_responses(
        test_cases,
        responses
    )

    # 4. Calculate metrics
    metrics = calculate_metrics(
    evaluation_results,
    responses
)

    # 5. Display detailed evaluation
    print_evaluation_results(evaluation_results)

    # 6. Display metrics
    print_metrics(metrics)

    # 7. Save results
    save_results(
        responses,
        evaluation_results,
        metrics
    )

    print("\nBASIC RAG EVALUATION COMPLETED!")


if __name__ == "__main__":
    main()
