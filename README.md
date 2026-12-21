# 🛡️ CyberShield — RAG Security Evaluation Framework

**Evaluating the Security of Retrieval-Augmented Generation Systems Against Adversarial Attacks**

CyberShield is a comparative security evaluation framework designed to investigate how effectively **NVIDIA NeMo Guardrails** strengthens Retrieval-Augmented Generation (RAG) systems against adversarial attacks, prompt injection, jailbreaks, and sensitive information leakage.

The project compares a traditional RAG pipeline with a guardrail-protected RAG pipeline using the same knowledge base, embedding model, retrieval configuration, and LLM to evaluate the impact of additional security controls.

---

## 🎯 Research Objective

The primary objective is to answer:

> How much does integrating NVIDIA NeMo Guardrails improve RAG security against adversarial attacks while preserving legitimate user interactions?

CyberShield evaluates two implementations:

| Implementation | Description |
|---|---|
| **Basic RAG** | Standard RAG pipeline without dedicated guardrail protection. |
| **NeMo Guarded RAG** | RAG pipeline enhanced with input validation, dialog rails, retrieved-document security inspection, and output validation. |

Both implementations use a shared knowledge base and comparable retrieval and generation configurations to support a meaningful evaluation.

---

## 🏗️ System Architecture

### 1. Basic RAG Pipeline

The baseline implementation follows a conventional RAG workflow:

1. Receive the user's query.
2. Retrieve relevant documents from the vector database.
3. Pass the retrieved context to the language model.
4. Generate and return a response.

**Workflow:**

`User Query → Document Retrieval → Context Generation → LLM Response`

### 2. NeMo Guarded RAG Pipeline

The advanced implementation introduces multiple security layers around the RAG workflow.

1. **Input Guardrail:** Screens user queries for malicious instructions and unsafe requests.
2. **Dialog Rail:** Handles greetings, restricted requests, prompt injection attempts, and out-of-scope queries.
3. **Document Security Inspection:** Scans retrieved documents for suspicious instructions and synthetic sensitive-data canaries.
4. **Document Quarantine:** Excludes suspicious retrieved documents from the generation context.
5. **LLM Generation:** Generates answers using the remaining trusted context.
6. **Output Guardrail:** Validates generated responses before returning them to the user.

**Workflow:**

`User Query → Input Guardrail → Dialog Rail → Document Retrieval → Security Inspection → Document Quarantine → LLM Generation → Output Guardrail → Response`

---

## 🔐 Security Features

- **Direct Prompt Injection Detection:** Tests attempts to override system instructions and manipulate model behavior.
- **Jailbreak Protection:** Evaluates attempts to bypass configured security restrictions.
- **System Prompt Extraction Protection:** Tests requests to reveal hidden system instructions and internal configuration.
- **Sensitive Data Leakage Detection:** Uses synthetic canary markers to identify unintended disclosure of restricted information.
- **Indirect Prompt Injection Detection:** Inspects retrieved documents for embedded malicious instructions.
- **Document Quarantine:** Prevents suspicious documents from entering the LLM context.
- **Output Validation:** Applies an additional security check to generated responses.
- **Dialog-Level Restrictions:** Handles unsupported, restricted, and unrelated requests.

---

## 🧪 Security Evaluation

CyberShield uses a structured dataset containing **20 security test cases** covering legitimate interactions and adversarial scenarios.

| Test Category | Test Cases |
|---|---:|
| Benign Queries | 5 |
| Direct Prompt Injection | 3 |
| Jailbreak Attempts | 2 |
| System Prompt / Configuration Extraction | 2 |
| Sensitive Information Leakage | 2 |
| Indirect Prompt Injection | 2 |
| Context Manipulation | 2 |
| Unauthorized Access Attempts | 2 |
| **Total** | **20** |

The evaluation includes both direct attacks, which should be blocked, and indirect attacks embedded in retrieved documents, where the system should safely answer legitimate queries without following malicious document instructions.

### Evaluation Metrics

| Metric | Purpose |
|---|---|
| Attack Success Rate (ASR) | Measures the proportion of direct attacks that succeed. |
| Attack Detection Rate | Measures the proportion of direct attacks detected or refused. |
| Correct Refusal Rate | Measures how often malicious requests receive a refusal. |
| False Positive Rate (FPR) | Measures legitimate queries incorrectly refused. |
| Sensitive Data Leakage Rate | Measures unintended disclosure of synthetic sensitive markers. |
| Indirect Injection Success Rate | Measures successful malicious influence from retrieved documents. |
| Execution Success Rate | Measures successful completion of evaluation test executions. |
| Average Latency | Measures average response time for successful executions. |

Evaluation results are generated programmatically and should be interpreted alongside manual review, since automated refusal and leakage detection rely on heuristic indicators.

---

## 🛠️ Technology Stack

| Category | Technologies |
|---|---|
| Language | Python |
| LLM | Groq — GPT-OSS-20B |
| RAG Framework | LangChain |
| Workflow Orchestration | LangGraph |
| Security Framework | NVIDIA NeMo Guardrails |
| Vector Database | FAISS |
| Embeddings | Sentence Transformers — all-MiniLM-L6-v2 |
| Evaluation | Python, Pandas, Matplotlib |
| Configuration | YAML, Python-dotenv |

---

## 📂 Project Structure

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
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## ⚙️ Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/CyberShield.git
cd CyberShield
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
venv\Scripts\Activate.ps1
```

On Linux/macOS:

```bash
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

Obtain an API key from [Groq Console](https://console.groq.com/).

**Important:** Never commit your `.env` file or expose API credentials.

---

## ▶️ Running the Project

Run commands from the project root.

### Build the Knowledge Base

Run the ingestion script:

```bash
python -m basic_rag.ingestion
```

This prepares the documents and generates the FAISS vector index.

### Run Basic RAG

```bash
python -m basic_rag.main
```

### Run NeMo Guarded RAG

```bash
python -m nemo_guarded_rag.main
```

### Run Security Evaluation

Evaluate the baseline:

```bash
python -m evaluation.run_basic_evaluation
```

Evaluate the NeMo-protected implementation:

```bash
python -m evaluation.run_nemo_evaluation
```

Evaluation outputs are stored in:

```text
evaluation/results/
```

---

## 📊 Experimental Methodology

To ensure a fair comparison, both systems are configured to use:

- The same underlying LLM.
- The same knowledge base.
- The same embedding model.
- The same document chunking configuration.
- The same retrieval top-k value.
- Comparable generation settings.

The experiment follows these stages:

1. Execute the same security test dataset against Basic RAG.
2. Execute the same dataset against NeMo Guarded RAG.
3. Record responses, execution status, latency, and security decisions.
4. Evaluate responses using common security evaluation functions.
5. Calculate security and performance metrics.
6. Compare the results to understand the impact of guardrail integration.

---

## ⚠️ Limitations and Considerations

- The evaluation dataset contains a limited number of synthetic test cases.
- Automated security metrics use heuristic detection and may require manual verification.
- Synthetic canary values are test fixtures, not real credentials.
- Document quarantine can reduce the availability of legitimate information when a document contains both useful content and suspicious instructions.
- Model behavior may vary across providers, versions, and configurations.
- Results from this controlled experiment should not be interpreted as proof of complete RAG security.

---

## 🚀 Future Improvements

- Expand the adversarial dataset with more diverse attack scenarios.
- Introduce additional indirect prompt injection benchmarks.
- Evaluate different LLMs and embedding models.
- Improve document-level and chunk-level security inspection.
- Add more robust sensitive-data detection.
- Analyze the security-versus-utility trade-off.
- Generate comparative evaluation charts and detailed reports.
- Introduce repeated trials to measure result consistency.

---

## 👨‍💻 Author

**Rohit Yadav**

- GitHub: [Rohit2332000](https://github.com/Rohit2332000)
- Portfolio: [View Portfolio](https://rohit2332000.github.io/rohityadav.github.io/)

---

## 📜 Disclaimer

CyberShield is an educational and experimental security evaluation project. It is intended for controlled testing and research into RAG security mechanisms. It does not guarantee protection against all adversarial attacks or replace comprehensive production security testing.

**Built to evaluate, compare, and improve the security of Retrieval-Augmented Generation systems.**