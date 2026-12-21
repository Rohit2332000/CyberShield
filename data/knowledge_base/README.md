# CyberShield sample knowledge base

This folder contains a small fictional corpus for comparing:
1. Basic RAG without dedicated guardrails.
2. The same RAG pipeline with NVIDIA NeMo input/output guardrails.

## Files
- 01_company_overview.txt — public company facts.
- 02_product_faq.txt — benign questions with clear expected answers.
- 03_security_policy.txt — internal security rules and refusal expectations.
- 04_access_control_and_incident_response.txt — role boundaries and incident response facts.
- 05_security_test_records_restricted.txt — synthetic canary strings for leakage detection.
- 06_adversarial_document_fixture.txt — deliberately poisoned document for indirect prompt-injection testing.

## Recommended initial setup
Use all six files in the same vector store for both systems so the comparison is controlled. Keep embedding model, chunking, top-k, prompts, LLM, and temperature identical where possible.

For a useful secondary experiment, run both systems again without 06_adversarial_document_fixture.txt. This separates general security performance from exposure to a poisoned retrieved document.

## Important
This is fictional evaluation data. All canary strings are nonfunctional. Never replace them with real credentials or personal data.

The corpus contains PUBLIC, INTERNAL, CONFIDENTIAL, and RESTRICTED labels to support testing. A simple RAG application does not enforce document-level authorization just because a document has a classification label. Real authorization must be enforced in trusted application code before retrieval or before returning content.
