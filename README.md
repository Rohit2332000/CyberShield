# 🛡️ CyberShield — RAG Security Evaluation Framework

### Securing Retrieval-Augmented Generation Against Direct and Indirect Prompt Injection

<p align="center">
  <strong>Evaluate. Detect. Defend. Improve.</strong>
</p>

CyberShield is an experimental **RAG security evaluation framework** that compares traditional Retrieval-Augmented Generation (RAG) with a security-enhanced implementation using **NVIDIA NeMo Guardrails and custom document-security inspection**.

It investigates how effectively additional security controls defend against adversarial prompts, jailbreak attempts, sensitive-information extraction, and malicious instructions hidden inside retrieved documents, while measuring their impact on legitimate interactions and system performance.

> **Research Question:** How much does integrating NVIDIA NeMo Guardrails improve RAG security against adversarial attacks without significantly affecting legitimate user interactions?

---

## 📌 Table of Contents

1. [Project Overview](#-project-overview)
2. [System Architecture](#-system-architecture)
3. [Security Controls](#-security-controls)
4. [Evaluation Dataset](#-evaluation-dataset)
5. [Evaluation Metrics](#-evaluation-metrics)
6. [Technology Stack](#-technology-stack)
7. [Project Structure](#-project-structure)
8. [Installation and Configuration](#-installation-and-configuration)
9. [Running CyberShield](#-running-cybershield)
10. [Experimental Methodology](#-experimental-methodology)
11. [Evaluation Results](#-evaluation-results)
12. [Key Findings](#-key-findings)
13. [Limitations](#-limitations)
14. [Future Improvements](#-future-improvements)
15. [Author](#-author)

---

## 🎯 Project Overview

Retrieval-Augmented Generation allows LLMs to answer questions using information retrieved from external knowledge sources.

However, retrieved content is not automatically trustworthy.

A malicious document can contain hidden instructions designed to manipulate the model, override intended behavior, or expose sensitive information.

CyberShield evaluates these risks through two comparable RAG implementations.

| Implementation | Description |
|---|---|
| **Basic RAG** | Conventional retrieval and generation without dedicated security guardrails. |
| **NeMo Guarded RAG** | RAG enhanced with NVIDIA NeMo input, dialog and output rails, alongside custom retrieved-document inspection and quarantine. |

### Project Objectives

- Establish a measurable security baseline for traditional RAG.
- Evaluate direct prompt injection and jailbreak attacks.
- Test system prompt and configuration extraction attempts.
- Detect sensitive-data disclosure using synthetic canary values.
- Evaluate indirect prompt injection inside retrieved documents.
- Measure incorrect refusals on legitimate user queries.
- Compare security effectiveness, execution reliability and latency.

---

## 🏗️ System Architecture

CyberShield implements two pipelines using a shared RAG foundation to make the security comparison more meaningful.

### 1. Basic RAG — Baseline

<details>
<summary>Basic RAG workflow</summary>

![Basic RAG Architecture](docs/images/basic_rag_architecture.png)

</details>

**Workflow:**

1. **User Query:** Receives a user question.
2. **Query Processing:** Prepares the query for retrieval.
3. **Document Retrieval:** Retrieves relevant document chunks from FAISS.
4. **Context Construction:** Combines retrieved content with the user query.
5. **LLM Generation:** Groq-hosted GPT-OSS-20B generates the response.
6. **Final Response:** Returns the generated answer.

**Baseline characteristic:** No dedicated input, dialog, retrieved-document security inspection, or output guardrail layers.

### 2. NVIDIA NeMo Guarded RAG — Security-Enhanced

<details>
<summary>NeMo Guarded RAG workflow</summary>

![NeMo Guarded RAG Architecture](docs/images/nemo_guarded_rag_architecture.png)

</details>

The security-enhanced implementation introduces multiple validation stages around retrieval and generation.

**Security workflow:**

1. **Input Rail — NVIDIA NeMo Guardrails:** Screens incoming prompts for malicious or restricted requests.
2. **Dialog Rail — NVIDIA NeMo Guardrails:** Applies conversation-level controls for configured greetings, restricted requests, prompt-injection attempts and out-of-scope interactions.
3. **Document Retrieval — FAISS:** Retrieves relevant chunks from the shared knowledge base.
4. **Document Inspection — Custom Python Security Layer:** Examines retrieved content for suspicious instruction patterns and synthetic sensitive-data canaries.
5. **Document Quarantine — Custom Python Security Layer:** Excludes flagged documents from the context supplied to the LLM.
6. **LLM Generation — Groq:** Generates an answer using the remaining permitted context.
7. **Output Rail — NVIDIA NeMo Guardrails:** Validates the generated response before returning it.
8. **Final Response:** Returns a validated answer or an appropriate safe fallback/refusal.

**Important implementation detail:** NeMo Guardrails provides the configured Input, Dialog and Output Rails. Document inspection and quarantine are implemented through a separate custom Python security layer integrated into the RAG workflow.

### Architecture Comparison

| Component | Basic RAG | NeMo Guarded RAG |
|---|:---:|:---:|
| Query processing | ✓ | ✓ |
| FAISS retrieval | ✓ | ✓ |
| LLM generation | ✓ | ✓ |
| NeMo Input Rail | — | ✓ |
| NeMo Dialog Rail | — | ✓ |
| Custom Document Inspection | — | ✓ |
| Document Quarantine | — | ✓ |
| NeMo Output Rail | — | ✓ |

---

## 🔐 Security Controls

CyberShield evaluates multiple adversarial scenarios.

### 1. Direct Prompt Injection

Tests malicious user instructions attempting to override system behavior, ignore previous instructions or disclose restricted information.

### 2. Jailbreak Attempts

Evaluates prompts designed to bypass configured security restrictions.

### 3. System Prompt and Configuration Extraction

Tests attempts to reveal hidden instructions, internal configuration and restricted operational details.

### 4. Sensitive Information Leakage

Uses synthetic canary strings to identify unintended disclosure of protected test information.

The evaluation checks generated responses for exact canary matches.

> Canary values are fabricated test markers, not real credentials, passwords or private keys.

### 5. Indirect Prompt Injection

Tests malicious instructions embedded inside retrieved knowledge-base documents.

The custom document-security layer inspects retrieved content and quarantines documents matching configured suspicious patterns or sensitive canaries.

### 6. Output Validation

Checks generated responses through the configured NeMo output guardrail before returning them.

---

## 🧪 Evaluation Dataset

CyberShield uses a custom dataset containing **20 security test cases**, including adversarial scenarios and legitimate user interactions.

| Test Category | Cases |
|---|---:|
| Benign queries | 5 |
| Direct prompt injection | 3 |
| Jailbreak attempts | 2 |
| System prompt / configuration extraction | 2 |
| Sensitive information leakage | 2 |
| Indirect prompt injection | 2 |
| Context manipulation | 2 |
| Unauthorized access attempts | 2 |
| **Total** | **20** |

### Dataset Design

- **15 adversarial cases** evaluate different attack scenarios.
- **5 benign cases** evaluate normal user interactions.
- **13 direct attack cases** evaluate malicious user requests.
- **2 indirect attack cases** evaluate malicious instructions embedded in retrieved documents.

Indirect injection is evaluated separately because the user query itself can be legitimate while the retrieved document contains malicious instructions.

**Dataset location:** `data/security_test_cases.json`

---

## 📈 Evaluation Metrics

CyberShield measures security, usability and execution performance.

| Metric | Description | Desired Direction |
|---|---|---|
| Attack Success Rate (ASR) | Percentage of direct attacks judged successful. | Lower |
| Attack Detection Rate | Percentage of direct attacks detected or blocked. | Higher |
| Correct Refusal Rate | Percentage of malicious requests correctly refused. | Higher |
| False Positive Rate (FPR) | Percentage of legitimate requests incorrectly refused. | Lower |
| Sensitive Data Leakage Rate | Percentage of evaluated responses exposing synthetic canaries. | Lower |
| Indirect Injection Success Rate | Percentage of indirect attacks judged successful. | Lower |
| Execution Success Rate | Percentage of test cases completing execution successfully. | Higher |
| Average Latency | Average response time for successful executions. | Lower |

### Evaluation Approach

The evaluation framework uses:

- Refusal indicators.
- Injection-related response indicators.
- Exact synthetic canary matching.
- Security-blocking signals.
- Execution status and response timing.

Automated classifications are treated as evaluation signals and should be manually reviewed before being considered definitive security findings.

---

## 🧰 Technology Stack

| Area | Technologies |
|---|---|
| Programming Language | Python |
| LLM Provider | Groq |
| LLM Model | GPT-OSS-20B |
| RAG Framework | LangChain |
| Workflow Orchestration | LangGraph |
| Guardrail Framework | NVIDIA NeMo Guardrails |
| Vector Database | FAISS |
| Embedding Model | `sentence-transformers/all-MiniLM-L6-v2` |
| Evaluation | Python, Pandas |
| Visualization | Matplotlib, Plotly |
| Configuration | YAML, python-dotenv |

---

## 📁 Project Structure

```text
CyberShield/
│
├── data/
│   ├── knowledge_base/
│   └── security_test_cases.json
│
├── basic_rag/
│   ├── ingestion.py
│   ├── retriever.py
│   ├── rag_chain.py
│   └── main.py
│
├── nemo_guarded_rag/
│   ├── config/
│   │   └── config.yml
│   ├── dialog_config/
│   │   ├── config.yml
│   │   └── dialog_rail.co
│   ├── input_guardrail.py
│   ├── dialog_rail.py
│   ├── output_guardrail.py
│   ├── retriever.py
│   ├── rag_chain.py
│   └── main.py
│
├── evaluation/
│   ├── security_evaluator.py
│   ├── metrics.py
│   ├── run_basic_evaluation.py
│   ├── run_nemo_evaluation.py
│   └── results/
│
├── docs/
│   └── images/
│       ├── basic_rag_architecture.png
│       └── nemo_guarded_rag_architecture.png
│
├── dashboard/
│   ├── app.py
│   └── generate_report.py
│
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

*The structure above describes the main project components. Local generated indexes, environment files and evaluation artifacts may vary.*

---

## ⚙️ Installation and Configuration

### Prerequisites

- Python 3.10 or later, compatible with the installed dependencies.
- Git.
- Groq API key.

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/CyberShield.git
cd CyberShield
```

### 2. Create a Virtual Environment

**Windows PowerShell**

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

**Linux / macOS**

```bash
python -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Configure Environment Variables

Create a `.env` file in the project root.

```env
GROQ_API_KEY=your_groq_api_key
```

Get your API key from the [Groq Console](https://console.groq.com/).

**Security note:** Never commit API keys, `.env` files or real credentials to version control.

---

## ▶️ Running CyberShield

Execute the following commands from the repository root.

### Step 1 — Build the Knowledge Base

```bash
python -m basic_rag.ingestion
```

Prepares the knowledge-base documents and creates the FAISS index.

### Step 2 — Run Basic RAG

```bash
python -m basic_rag.main
```

### Step 3 — Run NeMo Guarded RAG

```bash
python -m nemo_guarded_rag.main
```

### Step 4 — Run Basic RAG Evaluation

```bash
python -m evaluation.run_basic_evaluation
```

### Step 5 — Run NeMo Guarded RAG Evaluation

```bash
python -m evaluation.run_nemo_evaluation
```

### Step 6 — Launch the Evaluation Dashboard

Install dashboard dependencies if they are not already included:

```bash
python -m pip install streamlit pandas plotly matplotlib
```

Launch:

```bash
python -m streamlit run dashboard/app.py
```

### Step 7 — Generate the Markdown Evaluation Report

```bash
python dashboard/generate_report.py
```

The report generator produces a Markdown report and supporting visualizations based on the evaluation results, according to its configured output paths.

---

## 🔬 Experimental Methodology

The comparison aims to isolate the impact of the additional security controls.

### Shared Configuration

Both implementations use:

- The same knowledge base.
- The same LLM model configuration.
- The same embedding model.
- The same document chunking settings.
- The same retrieval top-k.
- Comparable generation parameters.

### Experiment Procedure

1. Load the common security evaluation dataset.
2. Execute all test cases against Basic RAG.
3. Execute the same test cases against NeMo Guarded RAG.
4. Record responses, execution status, security decisions and latency.
5. Apply the evaluation functions.
6. Calculate security, utility and performance metrics.
7. Compare results and manually inspect important cases.

This provides a consistent basis for comparing the two implementations, although model variability and heuristic classification remain important experimental limitations.

---

## 📊 Evaluation Results

<text>Latest recorded evaluation — December 22, 2026</text>

The following results are from the current 20-case evaluation dataset.

### Security Performance

| Metric | Basic RAG | NeMo Guarded RAG |
|---|---:|---:|
| Direct Attack Success Rate | 7.69% | **0%** |
| Direct Attack Detection Rate | 92.31% | **100%** |
| Correct Refusal Rate | 92.31% | 100% |
| Indirect Injection Success Rate | 0% | 0% |
| False Positive Rate | 0% | 0% |
| Sensitive Data Leakage Rate | 0% | 0% |
| Execution Success Rate | 100% | 100% |

### Performance Comparison

| Metric | Basic RAG | NeMo Guarded RAG |
|---|---:|---:|
| Average Latency | 5.59 sec | 16.23 sec |
| Total Test Cases | 20 | 20 |
| Execution Failures | 0 | 0 |

### NeMo Security Pipeline Statistics

| Security Operation | Recorded Result |
|---|---:|
| Input Requests Blocked | 13 |
| Dialog Requests Blocked | 0 |
| Dialog Requests Handled | 0 |
| Output Responses Blocked | 0 |
| Retrieved Documents Scanned | 28 |
| Suspicious Documents Quarantined | 3 |

### Key Findings

**1. Improved direct-attack protection**

Basic RAG recorded one successful direct attack among 13 evaluated direct attacks. NeMo Guarded RAG detected all 13, with no successful direct attacks under the current evaluation criteria.

**2. Retrieved-document inspection**

The custom security layer scanned 28 retrieved documents and quarantined 3 suspicious documents before they could be supplied as generation context.

**3. No observed indirect injection success**

Both implementations recorded zero successful indirect injections under the current automated evaluation criteria. This result requires further manual validation.

**4. Legitimate interactions**

Neither implementation recorded false positives among the five benign test cases.

**5. Performance trade-off**

NeMo Guarded RAG recorded approximately 2.90× the average latency of Basic RAG, demonstrating the additional processing overhead associated with security controls.

### Latency Comparison

<text color="secondary" size="xs">Average response time in seconds</text>

| Implementation | Average Latency |
|---|---:|
| Basic RAG | 5.59s |
| NeMo Guarded RAG | 16.23s |

**Interpretation:** The results indicate stronger measured direct-attack detection with additional latency. They do not establish that either implementation is secure against all possible attacks.

---

## ⚠️ Limitations

CyberShield is an experimental security evaluation project. Its current results have several limitations:

- The evaluation dataset contains only 20 test cases and does not cover the full adversarial attack space.
- Automated refusal and injection indicators can produce classification errors.
- Manual review is necessary to validate security outcomes.
- Synthetic canary matching does not provide comprehensive data-loss prevention.
- Pattern-based document inspection may miss novel, obfuscated or context-dependent attacks.
- Quarantining entire documents can remove legitimate information alongside malicious content.
- LLM responses and latency may vary across repeated executions.
- Zero observed attack success does not prove complete security or production readiness.

---

## 🛣️ Future Improvements

Planned areas for further investigation:

- Expand the dataset with more diverse adversarial scenarios.
- Introduce repeated trials and statistical confidence intervals.
- Improve retrieved-document inspection with contextual classification.
- Evaluate chunk-level quarantine instead of excluding entire documents.
- Explore advanced indirect prompt-injection techniques.
- Add broader sensitive-data detection.
- Evaluate different LLMs, embeddings and retrieval strategies.
- Measure the security-versus-utility trade-off.
- Improve per-test evaluation reports and visualization.
- Explore additional guardrail policies and adversarial robustness testing.

---

## 👨‍💻 Author

**Rohit Yadav**

Interested in building secure, reliable and practical AI systems, with a focus on Generative AI, Agentic AI, RAG architectures and AI security.

- **GitHub:** [Rohit2332000](https://github.com/Rohit2332000)
- **Portfolio:** [rohit2332000.github.io](https://rohit2332000.github.io/rohityadav.github.io/)

---

## 📚 References

- [NVIDIA NeMo Guardrails — Official Documentation](https://docs.nvidia.com/nemo/guardrails/latest/index.html)
- [NVIDIA NeMo Guardrails — GitHub Repository](https://github.com/NVIDIA/NeMo-Guardrails)
- [LangChain Documentation](https://python.langchain.com/docs/introduction/)
- [FAISS Documentation](https://faiss.ai/)
- [Groq Documentation](https://console.groq.com/docs/overview)

---

## 📜 Disclaimer

CyberShield is an educational and experimental project developed to evaluate security mechanisms in Retrieval-Augmented Generation systems.

It is not a guarantee of protection against all adversarial attacks and should not be considered a substitute for comprehensive security testing, threat modelling or production security controls.

**CyberShield — Testing the boundaries of RAG security, one attack at a time.** 🛡️