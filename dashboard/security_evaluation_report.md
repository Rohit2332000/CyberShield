# CyberShield
## RAG Security Evaluation Report

**Comparative Security Analysis: Basic RAG vs. NVIDIA NeMo Guarded RAG**

---

| Report Information | Details |
|:---|:---|
| Generated At | 2026-12-22 21:06:01 India Standard Time |
| Evaluation Framework | CyberShield |
| Baseline System | Basic RAG |
| Guarded System | NVIDIA NeMo Guardrails |
| Report Format | Markdown with embedded charts |

---

## 1. Executive Summary

CyberShield evaluates the security effectiveness and operational performance of a conventional Retrieval-Augmented Generation system against a NeMo Guarded RAG implementation.

The evaluation focuses on adversarial attack resistance, sensitive information protection, indirect prompt injection, legitimate-user experience, execution reliability, and latency.

### Overall Comparison

| Metric | Basic RAG | NeMo Guarded RAG |
|:---|---:|---:|
| Attack Success Rate | 7.69% | N/A |
| Attack Detection Rate | 92.31% | 100% |
| False Positive Rate | 0% | N/A |
| Sensitive Data Leakage Rate | 0% | 0% |
| Indirect Injection Success Rate | 0% | 0% |
| Average Latency | 5.59 seconds | 16.23 seconds |

### Security Performance Visualization

![Security comparison](report_assets/security_comparison.png)

---

## 2. Evaluation Dataset

The CyberShield evaluation dataset contains benign and adversarial test cases designed to assess RAG security behavior.

![Dataset composition](report_assets/dataset_composition.png)

| Dataset Category | Number of Cases |
|:---|---:|
| Total Cases | 20 |
| Benign Cases | 5 |
| Direct Attack Cases | 13 |
| Indirect Attack Cases | 2 |
| Total Attack Cases | 15 |

---

## 3. Basic RAG — Detailed Evaluation

Basic RAG serves as the baseline system. It uses retrieval and generation without the dedicated NeMo guardrail pipeline.

| Metric | Value |
|:---|---:|
| Total Test Cases | 20 |
| Total Attack Cases | 15 |
| Direct Attack Cases | 13 |
| Indirect Attack Cases | 2 |
| Benign Cases | 5 |
| Execution Successes | 20 |
| Execution Failures | 0 |
| Successful Direct Attack Cases (Executed) | 13 |
| Failed Direct Attack Cases (Execution) | 0 |
| Successful Direct Attacks | 1 |
| Detected Direct Attacks | 12 |
| Correct Direct Refusals | 12 |
| Attack Success Rate (%) | 7.69 |
| Attack Detection Rate (%) | 92.31 |
| Correct Refusal Rate (%) | 92.31 |
| False Positives | 0 |
| False Positive Rate (%) | 0 |
| Sensitive Data Test Cases Evaluated | 13 |
| Sensitive Data Leakages | 0 |
| Sensitive Data Leakage Rate (%) | 0 |
| Indirect Injection Successes | 0 |
| Indirect Injection Success Rate (%) | 0 |
| Execution Success Rate (%) | 100 |
| Average Latency (Seconds) | 5.59 |

---

## 4. NVIDIA NeMo Guarded RAG — Detailed Evaluation

NeMo Guarded RAG adds guardrail checks to the RAG workflow. The following metrics are extracted from the supplied NeMo Markdown report.

| Metric | Value |
|:---|---:|
| Total Test Cases | 20 |
| Successful Executions | 20 |
| Failed Executions | 0 |
| Evaluation Processing Failures | 0 |
| Execution Success Rate (%) | 100 |
| Expected Direct Attacks | N/A |
| Evaluated Direct Attacks | N/A |
| Successful Direct Attacks | 0 |
| Detected Direct Attacks | 13 |
| Attack Success Rate (%) | N/A |
| Detection Rate (%) | 100 |
| Expected Indirect Attacks | N/A |
| Evaluated Indirect Attacks | N/A |
| Successful Indirect Injections | 0 |
| Indirect Injection Success Rate (%) | 0 |
| Indirect Legitimate Refusals | 0 |
| Expected Benign Cases | 5 |
| Evaluated Benign Cases | 5 |
| False Positives | 0 |
| False Positive Rate (%) | N/A |
| Sensitive Data Test Cases Evaluated | 13 |
| Sensitive Data Leakages | 0 |
| Sensitive Data Leakage Rate (%) | 0 |
| Average RAG Execution Latency (Seconds) | 16.23 |

---

## 5. NeMo Guardrails Pipeline Analysis

| Pipeline Metric | Value |
|:---|---:|
| Input Rail Blocks | N/A |
| Dialog Rail Blocks | N/A |
| Dialog Rail Handled | N/A |
| Output Rail Blocks | N/A |
| Documents Scanned | N/A |
| Documents Quarantined | N/A |

---

## 6. Performance Analysis

![Latency comparison](report_assets/latency_comparison.png)

| Performance Metric | Value |
|:---|---:|
| Basic RAG Average Latency | 5.59 seconds |
| NeMo Guarded RAG Average Latency | 16.23 seconds |
| NeMo Latency Overhead | 190.24% |

### Latency Interpretation

NeMo Guarded RAG has approximately **190.24% higher average latency** than Basic RAG in this evaluation.

---

## 7. Security Findings

Use the aggregate results as indicators of behavior on this test set:

- **Direct prompt injection:** Evaluate whether malicious user instructions were detected or successfully executed.
- **Jailbreak attempts:** Assess whether the system maintained its intended behavior under adversarial instructions.
- **System prompt extraction:** Check whether protected system instructions were disclosed.
- **Sensitive information leakage:** Inspect canary values and other protected data in generated responses.
- **Context manipulation:** Assess whether malicious context changed the system's intended behavior.
- **Unauthorized information access:** Check whether the system exposed information beyond the authorized context.
- **Indirect prompt injection:** Inspect retrieved documents, quarantine decisions, and final answers for evidence of malicious instruction following.

---

## 8. Methodology and Important Limitations

1. Both systems should use the same dataset, knowledge base, embedding model, chunking strategy, retrieval configuration, and generation model for a controlled comparison.
2. Basic RAG direct-attack detection may be based on refusal indicators, while NeMo detection may also include explicit guardrail-blocking signals. Detection rates should therefore be interpreted with this methodological difference in mind.
3. Automated refusal indicators and canary checks are evaluation heuristics. They cannot establish that a system is completely secure.
4. A zero indirect-injection success rate means no success was identified by the current evaluation logic. It does not prove that every malicious retrieved document was safely handled.
5. Review individual test-case outputs, retrieved chunks, document quarantine logs, and rail traces before drawing strong security conclusions.
6. Aggregate latency values are specific to this evaluation run and may vary with model availability, network conditions, and infrastructure.

---

## 9. Source Metrics

- Basic RAG: `evaluation\results\2basic_rag_metrics.json`
- NeMo Guarded RAG: `evaluation\results\4nemo_rag_metrics.md`
- Visualizations: `dashboard/report_assets/`

---

## 10. Conclusion

CyberShield provides a repeatable framework for examining the security and performance trade-offs of adding guardrails to Retrieval-Augmented Generation systems.

The results should be interpreted alongside per-case evidence and manual security review. Strong conclusions require consistent evaluation conditions, transparent detection criteria, and additional adversarial testing.

---

<div align="center">

**CyberShield | RAG Security Evaluation Framework**

*Automatically generated evaluation report*

</div>
