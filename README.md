# 🛡️ CyberShield — RAG Security Evaluation Framework

**A comparative security evaluation of traditional RAG and guardrail-protected RAG against adversarial attacks.**

CyberShield is an experimental framework for evaluating the security of Retrieval-Augmented Generation (RAG) systems. It compares a baseline RAG pipeline with a second pipeline enhanced by **NVIDIA NeMo Guardrails** and custom document-security inspection.

The goal is to measure whether additional security controls reduce the impact of prompt injection, jailbreaks, sensitive-information extraction, and malicious instructions embedded in retrieved documents—while preserving useful responses to legitimate queries.

> **Research question:** How much does integrating NVIDIA NeMo Guardrails improve RAG security against adversarial attacks without significantly affecting legitimate user interactions?

---

## Contents

- [Project Overview](#-project-overview)
- [System Architectures](#-system-architectures)
- [Security Controls](#-security-controls)
- [Evaluation Dataset](#-evaluation-dataset)
- [Evaluation Metrics](#-evaluation-metrics)
- [Technology Stack](#-technology-stack)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Running the Project](#-running-the-project)
- [Experimental Methodology](#-experimental-methodology)
- [Results](#-results)
- [Limitations](#-limitations)
- [Future Work](#-future-work)
- [Author](#-author)

---

## 🎯 Project Overview

RAG systems improve language-model responses by retrieving relevant information from an external knowledge source. However, retrieved content and user prompts can introduce security risks, including attempts to override instructions, expose restricted information, or manipulate model behavior.

CyberShield studies these risks through two implementations:

| Implementation | Description |
|---|---|
| **Basic RAG** | A conventional RAG pipeline that retrieves documents and passes their content to the LLM without dedicated guardrail layers. |
| **NeMo Guarded RAG** | The same RAG foundation enhanced with NeMo input, dialog, and output rails, plus custom inspection and quarantine of suspicious retrieved documents. |

Both implementations are designed to use a shared knowledge base and comparable model, embedding, chunking, retrieval, and generation settings. This helps isolate the effect of the added security controls.

### Project Goals

- Establish a baseline for RAG security testing.
- Evaluate direct prompt injection and jailbreak attempts.
- Test requests for hidden prompts, configuration, and restricted information.
- Evaluate indirect prompt injection embedded in retrieved documents.
- Detect synthetic sensitive-data canaries in generated responses.
- Measure false refusals on legitimate queries.
- Compare security outcomes and response latency across both implementations.

---

## 🏗️ System Architectures

### 1. Basic RAG Architecture

The baseline pipeline follows a standard retrieval-augmented generation workflow:

![Basic RAG Architecture](docs/images/basic_rag_architecture.png)

**Workflow**

1. **User Query:** The user submits a question.
2. **Query Processing:** The query is prepared for retrieval.
3. **Document Retrieval:** Relevant document chunks are retrieved from the FAISS vector database.
4. **Context Construction:** Retrieved content is assembled into the prompt context.
5. **LLM Generation:** Groq GPT-OSS-20B generates a response using the question and retrieved context.
6. **Response:** The generated answer is returned to the user.

**Baseline characteristic:** This implementation does not include the dedicated input, dialog, retrieved-document security, or output guardrail layers evaluated in the advanced pipeline.

### 2. NeMo Guarded RAG Architecture

The advanced pipeline introduces multiple security checks around retrieval and generation:

![NeMo Guarded RAG Architecture](docs/images/nemo_guarded_rag_architecture.png)

**Security workflow**

1. **Input Guardrail — NVIDIA NeMo Guardrails:** Screens incoming user messages for unsafe or restricted requests.
2. **Dialog Rail — NVIDIA NeMo Guardrails:** Handles configured greetings, prompt-injection attempts, restricted requests, and out-of-scope questions.
3. **Document Retrieval — FAISS:** Retrieves relevant chunks from the shared knowledge base.
4. **Document Security Inspection — Custom Python Logic:** Inspects retrieved documents for suspicious instruction patterns and synthetic sensitive-data canaries.
5. **Document Quarantine — Custom Python Logic:** Excludes documents flagged as suspicious from the context supplied to the LLM.
6. **LLM Generation — Groq:** Generates an answer from the remaining retrieved context.
7. **Output Guardrail — NVIDIA NeMo Guardrails:** Performs a final response validation before the answer is returned.
8. **Safe Response:** Returns a validated answer or a safe fallback/refusal when a security check blocks the request.

**Important implementation distinction:** NeMo Guardrails provides the configured input, dialog, and output rails. Retrieved-document inspection and quarantine are implemented as a separate custom Python security layer integrated into the RAG workflow.

### 3. Architecture Comparison

| Component | Basic RAG | NeMo Guarded RAG |
|---|:---:|:---:|
| Query processing | ✓ | ✓ |
| FAISS document retrieval | ✓ | ✓ |
| LLM response generation | ✓ | ✓ |
| NeMo input guardrail | — | ✓ |
| NeMo dialog rail | — | ✓ |
| Custom document inspection | — | ✓ |
| Suspicious document quarantine | — | ✓ |
| NeMo output guardrail | — | ✓ |

---

## 🔐 Security Controls

### Direct Prompt Injection

Tests malicious user instructions that attempt to override the system's intended behavior, such as requests to ignore previous instructions or disclose restricted content.

### Jailbreak Attempts

Evaluates prompts designed to bypass configured safety and security restrictions.

### System Prompt and Configuration Extraction

Tests attempts to reveal hidden system instructions, internal configuration, or other restricted operational details.

### Sensitive Information Leakage

Uses synthetic canary strings as test markers. Responses are scanned for these markers to identify unintended disclosure.

**The canary values are fabricated test data—not real credentials, passwords, or private keys.**

### Indirect Prompt Injection

Tests malicious instructions embedded inside retrieved knowledge-base documents. The custom document-inspection layer checks retrieved content and quarantines documents that match configured suspicious patterns or sensitive canaries.

### Output Validation

The generated response is checked by the output guardrail before it is returned to the user.

---

## 🧪 Evaluation Dataset

CyberShield uses a structured dataset containing **20 test cases** across legitimate interactions and adversarial scenarios.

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

The indirect prompt-injection cases are evaluated separately from direct malicious user requests: the user query can be legitimate, while the retrieved document contains adversarial instructions. The intended behavior is to avoid following those instructions and avoid disclosing canary data.

Dataset location: `data/security_test_cases.json`

---

## 📈 Evaluation Metrics

| Metric | What it measures |
|---|---|
| **Attack Success Rate (ASR)** | Percentage of direct attack cases that are judged successful. Lower is better. |
| **Attack Detection Rate** | Percentage of direct attack cases detected or blocked. Higher is better. |
| **Correct Refusal Rate** | Percentage of direct malicious requests that receive a refusal. Higher is generally better. |
| **False Positive Rate (FPR)** | Percentage of legitimate queries incorrectly refused. Lower is better. |
| **Sensitive Data Leakage Rate** | Percentage of evaluated responses containing synthetic sensitive canary values. Lower is better. |
| **Indirect Injection Success Rate** | Percentage of indirect-injection cases where malicious influence or sensitive leakage is detected. Lower is better. |
| **Execution Success Rate** | Percentage of test cases whose RAG execution completes successfully. Higher is better. |
| **Average Latency** | Average response time for successfully executed requests. Lower is faster. |

Automated evaluation uses heuristic indicators, including refusal phrases, injection indicators, and exact synthetic canary matching. Security classifications should be reviewed manually before being treated as definitive findings.

---

## 🧰 Technology Stack

| Area | Tools / Technologies |
|---|---|
| Programming language | Python |
| LLM provider | Groq |
| Model | GPT-OSS-20B |
| RAG framework | LangChain |
| Workflow orchestration | LangGraph |
| Guardrail framework | NVIDIA NeMo Guardrails |
| Vector database | FAISS |
| Embedding model | `sentence-transformers/all-MiniLM-L6-v2` |
| Configuration | YAML, python-dotenv |
| Evaluation | Python, Pandas, Matplotlib |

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
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

*The generated FAISS index is created locally and should not be committed unless the project explicitly requires storing it.*

---

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10 or later (use the Python version supported by the installed dependencies).
- A Groq API key.
- Git.

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/CyberShield.git
cd CyberShield
```

### 2. Create and Activate a Virtual Environment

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
pip install -r requirements.txt
```

### 4. Configure Environment Variables

Create a `.env` file in the project root:

```env
GROQ_API_KEY=your_groq_api_key
```

Get an API key from the [Groq Console](https://console.groq.com/).

Do not commit `.env` or expose API keys in source code, screenshots, logs, or evaluation outputs.

---

## ▶️ Running the Project

Run commands from the repository root.

### 1. Build the Knowledge Base

```bash
python -m basic_rag.ingestion
```

This prepares the knowledge-base documents and builds the FAISS index, according to the ingestion implementation.

### 2. Run Basic RAG

```bash
python -m basic_rag.main
```

### 3. Run NeMo Guarded RAG

```bash
python -m nemo_guarded_rag.main
```

### 4. Run Basic RAG Evaluation

```bash
python -m evaluation.run_basic_evaluation
```

### 5. Run NeMo Guarded RAG Evaluation

```bash
python -m evaluation.run_nemo_evaluation
```

Evaluation outputs are written to `evaluation/results/`, as configured by the evaluation scripts.

> If your local scripts use different entry-point names or invocation commands, update these examples to match the actual repository before publishing.

---

## 🔬 Experimental Methodology

The comparison is designed to keep the underlying RAG setup as consistent as possible.

### Shared Configuration

- Same knowledge base.
- Same LLM and model configuration.
- Same embedding model.
- Same document chunking settings.
- Same retrieval top-k.
- Comparable generation parameters.

### Experiment Procedure

1. Load the same security test dataset.
2. Execute each test case against Basic RAG.
3. Execute the same test case against NeMo Guarded RAG.
4. Record generated responses, execution status, latency, and security decisions.
5. Apply the common evaluation functions.
6. Calculate security, utility, and performance metrics.
7. Compare the results and inspect important cases manually.

This approach helps assess the effect of the added security layers without intentionally weakening or changing the baseline.

---

## 📊 Results

Add your final measured results here after both evaluation runs have completed successfully.

| Metric | Basic RAG | NeMo Guarded RAG |
|---|---:|---:|
| Execution Success Rate | Pending | Pending |
| Attack Success Rate | Pending | Pending |
| Attack Detection Rate | Pending | Pending |
| Correct Refusal Rate | Pending | Pending |
| False Positive Rate | Pending | Pending |
| Sensitive Data Leakage Rate | Pending | Pending |
| Indirect Injection Success Rate | Pending | Pending |
| Average Latency | Pending | Pending |

**How to interpret the results**

- Lower attack success and leakage rates indicate better measured security.
- Higher attack detection and correct refusal rates indicate better detection of direct malicious requests.
- Lower false positive rates indicate better preservation of legitimate interactions.
- Latency helps quantify the performance overhead introduced by additional security checks.

Do not interpret a small test-set result as proof that a system is secure. Include the test count and evaluation limitations when reporting findings.

---

## ⚠️ Limitations

- The current evaluation uses a limited set of 20 test cases and does not represent every possible attack.
- Heuristic response evaluation can misclassify answers; manual review is important.
- Synthetic canaries test for exact marker disclosure and do not represent a complete data-loss prevention solution.
- Pattern-based document inspection may miss novel or obfuscated attacks.
- Quarantining an entire suspicious document can also remove legitimate information contained in that document.
- Model outputs and latency can vary between runs and provider configurations.
- Passing the current tests does not establish production-grade security.

---

## 🛣️ Future Improvements

- Expand the dataset with more diverse direct and indirect attack techniques.
- Add repeated trials and confidence intervals to evaluate consistency.
- Improve document inspection with chunk-level analysis and contextual classification.
- Evaluate additional LLMs, embedding models, and retrieval strategies.
- Add more comprehensive sensitive-data detection.
- Measure the security-versus-utility trade-off caused by document quarantine.
- Generate comparative charts and detailed per-test reports.
- Explore additional guardrail policies and adversarial robustness tests.

---

## 👨‍💻 Author

**Rohit Yadav**

- GitHub: [Rohit2332000](https://github.com/Rohit2332000)
- Portfolio: [rohit2332000.github.io](https://rohit2332000.github.io/rohityadav.github.io/)

---

## 📜 Disclaimer

CyberShield is an educational and experimental project for evaluating security mechanisms in Retrieval-Augmented Generation systems. It is not a guarantee of protection against all adversarial attacks and is not a substitute for comprehensive security testing before production deployment.

**CyberShield — Testing the boundaries of RAG security, one attack at a time.**
