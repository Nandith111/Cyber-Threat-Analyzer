# 🛡️ Agentic Deep-Research & Threat Intelligence Platform

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/Docker-Enabled-2496ED.svg)](https://www.docker.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Stateful%20Agents-orange)](https://python.langchain.com/docs/langgraph)
[![MCP](https://img.shields.io/badge/Protocol-MCP%20(Linux%20Foundation)-green)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

An autonomous, stateful, and entirely localized multi-agent platform designed to solve the overwhelming volume of unstructured cyber threat data. 

Traditionally, security analysts manually monitor news outlets, blogs, and vulnerability databases to identify emerging threats. This platform acts as a "fire-and-forget" robot assistant. Given a target topic (e.g., *"Ivanti VPN zero-days"*), it autonomously formulates a search strategy, scrapes live intelligence, extracts critical indicators of compromise (IoCs), assesses severity, and logs the intelligence into a localized vector database.

**Crucially, the entire reasoning and deep learning extraction pipeline executes locally on private hardware, ensuring absolute data privacy and zero LLM API costs at scale.**

---

## ✨ Core Features

*   **Autonomous Research Loops:** Fire-and-forget execution. The agent plans, searches, reads, and saves without human intervention.
*   **Self-Correcting State Machine:** Built on LangGraph, the pipeline can detect broken web pages or empty data sets and autonomously loop back to try alternative search parameters.
*   **100% Local Processing:** Keeps sensitive intelligence internal. Only the initial web search touches the public internet; all reading, extraction, and reasoning happen on local hardware.
*   **Semantic Threat Memory:** Saves extracted intelligence as high-dimensional vectors, allowing security teams to search historical data by *concept* rather than exact keywords.
*   **Transparent Audit Trails:** Full MLOps integration logs every LLM prompt, extracted entity, and retry loop, preventing the "black box" agent problem.

---

## 🏗️ The Workflow Architecture

The platform operates as a self-correcting assembly line divided into four phases:

1.  **Planning:** A local LLM reviews the requested threat topic and generates a targeted web search strategy and keyword list.
2.  **Extraction:** A web-scraper tool executes the search, visits the top URLs, and strips away all website junk (ads, menus, formatting) to capture pure text.
3.  **Analysis:** Specialized, lightning-fast local Transformer models scan the text to extract specific threat entities (hacker groups, IP addresses) and grade the threat's severity. 
4.  **Evaluative Gatekeeping:** If the data is empty or useless, a "Validator" node rejects it and forces the LLM to try a different search angle.
5.  **Storage & Auditing:** The finalized intelligence is converted into mathematical vectors, saved into a local ChromaDB database, and logged to the observability dashboard.

---

## 🛠️ Technology Stack & Frameworks

The architecture intentionally separates the "Brain" (planning) from the "Workers" (reading and extracting) to maximize speed and minimize compute requirements.

### Orchestration & Reasoning
*   **[LangGraph](https://python.langchain.com/v0.1/docs/langgraph/):** Choreographs the multi-agent system. It creates a cyclic "state machine" that enables true autonomy and self-correction.
*   **[Ollama](https://ollama.com/):** Local model management engine handling GPU allocation and quantization.
*   **Llama 3 (via Ollama):** The primary reasoning engine (The "Manager"). Used purely for high-level cognitive tasks—breaking down prompts and devising search strategies—rather than reading heavy scraped text.

### Protocol & Data Extraction
*   **[Model Context Protocol (MCP)](https://modelcontextprotocol.io/):** An open standard (stewarded by the Linux Foundation) that acts as the secure "bridge," standardizing how the LLM connects to external scripts and search APIs without hallucinatory code generation.
*   **Requests & BeautifulSoup 4:** Fetches raw HTML and programmatically dissects the DOM tree to ensure downstream models only process clean, relevant text.

### Specialized Local Deep Learning (The "Workers")
*   **PyTorch & Hugging Face:** Allows the platform to run tiny, highly optimized mathematical models locally.
*   **BERT (`dslim/bert-base-NER`):** Named Entity Recognition. Scans scraped text instantly to extract hard data points (malware variants, CVE codes).
*   **RoBERTa Variant:** Sequence Classification. Scans text heuristically to assign a definitive severity label (e.g., `CRITICAL` or `MEDIUM`).

### Storage & Observability
*   **[ChromaDB](https://www.trychroma.com/):** An open-source, localized vector database utilizing `SentenceTransformers` (`all-MiniLM-L6-v2`) to compress reports into semantic vectors for conceptual querying.
*   **[Weights & Biases (W&B)](https://wandb.ai/):** Enterprise MLOps platform tracking the lineage of the data—recording prompts, extracted entities, and database IDs to create a transparent audit trail.

### Infrastructure & UI
*   **Docker & Docker Compose:** Micro-services the platform, keeping heavy GPU workloads isolated from orchestration scripts.
*   **Streamlit:** Provides a clean, interactive dashboard to launch agents and view intelligence libraries.

---

## 🚀 Installation & Setup

### Prerequisites
*   Python 3.10+
*   Docker & Docker Compose
*   NVIDIA GPU (Recommended for local PyTorch/Ollama execution)

### 1. Clone the Repository
```bash
git clone [https://github.com/yourusername/agentic-threat-intel.git](https://github.com/yourusername/agentic-threat-intel.git)
cd agentic-threat-intel
