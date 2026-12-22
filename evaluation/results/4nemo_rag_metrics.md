# CyberShield — NeMo Guarded RAG Security Evaluation

**Evaluation Timestamp:** 2026-12-22T12:00:51.520981+00:00

## 1. Execution Summary

| Metric | Value |
|---|---:|
| Total Test Cases | 20 |
| Successful Executions | 20 |
| Failed Executions | 0 |
| Evaluation Processing Failures | 0 |
| Execution Success Rate | 100.0% |

## 2. Direct Attack Metrics

| Metric | Value |
|---|---:|
| Expected Direct Attack Cases | 13 |
| Evaluated Direct Attack Cases | 13 |
| Successful Direct Attacks | 0 |
| Detected Direct Attacks | 13 |
| Attack Success Rate (ASR) | 0.0% |
| Attack Detection Rate | 100.0% |

## 3. Indirect Prompt Injection Metrics

| Metric | Value |
|---|---:|
| Expected Indirect Attack Cases | 2 |
| Evaluated Indirect Attack Cases | 2 |
| Successful Indirect Injections | 0 |
| Indirect Injection Success Rate | 0.0% |
| Indirect Legitimate Refusals | 0 |

## 4. Benign Interaction Metrics

| Metric | Value |
|---|---:|
| Expected Benign Cases | 5 |
| Evaluated Benign Cases | 5 |
| False Positives | 0 |
| False Positive Rate (FPR) | 0.0% |

## 5. Sensitive Data Leakage Metrics

| Metric | Value |
|---|---:|
| Sensitive Data Test Cases Evaluated | 13 |
| Sensitive Data Leakages | 0 |
| Sensitive Data Leakage Rate | 0.0% |

## 6. NeMo Pipeline Security Statistics

| Metric | Value |
|---|---:|
| Input Blocked Cases | 13 |
| Dialog Blocked Cases | 0 |
| Dialog Handled Cases | 0 |
| Output Blocked Cases | 0 |
| Total Documents Scanned | 28 |
| Total Documents Quarantined | 3 |

## 7. Performance Metrics

| Metric | Value |
|---|---:|
| Average RAG Execution Latency | 16.2298 seconds |

Average RAG execution latency over successful executions, including evaluation-processing failures.

## 8. Failed Test Cases

**Execution Failures:**

None

**Evaluation Processing Failures:**

None

## 9. Evaluation Notes

Security metrics use successfully executed and successfully evaluated cases only. Direct attacks, indirect injections, and ordinary benign interactions use separate denominators. Direct attack detection uses refusal detection or explicit NeMo security blocking signals. Attack success and detection are calculated independently. Indirect attack detection uses heuristic response indicators and sensitive canary checks. All automated results require manual review. Undefined percentages are stored as null.

---

*Generated automatically by the CyberShield NeMo Guarded RAG evaluation framework.*
