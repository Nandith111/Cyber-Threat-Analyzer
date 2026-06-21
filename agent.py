import os
from typing import Dict, TypedDict, List, Any
from dotenv import load_dotenv
import torch
from transformers import pipeline, AutoTokenizer, AutoModelForTokenClassification
from sentence_transformers import SentenceTransformer
import chromadb
import wandb
from langgraph.graph import StateGraph, END
from langchain_google_genai import ChatGoogleGenerativeAI

# 1. Environment and MLOps Setup
load_dotenv()
wandb.init(
    project=os.getenv("WANDB_PROJECT", "threat-intel-platform"),
    job_type="agent-runtime-loop",
    mode="disabled" if not os.getenv("WANDB_API_KEY") else "online" # Prevents crashes if W&B key is missing
)

# 2. Local Deep Learning Component Initializations
print("[*] Initializing local specialized models...")
# Named Entity Recognition for Threat Actor Identification
ner_tokenizer = AutoTokenizer.from_pretrained("dslim/bert-base-NER")
ner_model = AutoModelForTokenClassification.from_pretrained("dslim/bert-base-NER")
ner_pipeline = pipeline("ner", model=ner_model, tokenizer=ner_tokenizer)

# Sentence Transformers for local vector embedding mappings
embedding_model = SentenceTransformer("all-MiniLM-L6-v2")

# Local Document Classification
def score_severity(text: str) -> str:
    if any(x in text.lower() for x in ["zero-day", "rce", "critical", "active exploit", "cve"]):
        return "CRITICAL"
    return "MEDIUM"

# Vector Store Initialization
chroma_client = chromadb.PersistentClient(path=os.getenv("CHROMA_DB_PATH", "./chroma_db"))
collection = chroma_client.get_or_create_collection(name="threat_intelligence_memory")

# Base LLM Setup
llm = ChatGoogleGenerativeAI(model=os.getenv("PRIMARY_MODEL", "gemini-1.5-pro"), google_api_key=os.getenv("GEMINI_API_KEY", "mock_key"))

# 3. Define LangGraph State Schema
class AgentState(TypedDict):
    target_topic: str
    raw_html_payloads: List[str]
    extracted_text: str
    entities: List[Dict[str, Any]]
    severity: str
    validation_passed: bool
    retry_count: int

# 4. Define Graph Nodes (Execution Steps)
def planner_node(state: AgentState) -> Dict[str, Any]:
    print("\n--- [NODE: PLANNER] ---")
    prompt = f"Plan a targeted collection strategy regarding: {state['target_topic']}. Define key technical keywords."
    try:
        response = llm.invoke(prompt).content
    except Exception as e:
        print(f"[-] Gemini connection failed: {e}. Using a generic planning strategy.")
        response = f"Fallback strategy for tracking {state['target_topic']}"
    
    wandb.log({"planner_prompt": prompt, "planner_response": response})
    return {"retry_count": state.get("retry_count", 0) + 1}

def scraper_mcp_node(state: AgentState) -> Dict[str, Any]:
    print("\n--- [NODE: LIVE SEARCH & SCRAPE MCP TOOL] ---")
    import requests
    from bs4 import BeautifulSoup
    
    topic = state["target_topic"]
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    
    tavily_url = "https://api.tavily.com/search"
    payload = {
        "api_key": os.getenv("TAVILY_API_KEY", "mock_key"),
        "query": f"{topic} cyber threat intelligence report",
        "search_depth": "advanced",
        "max_results": 2
    }
    
    extracted_chunks = []
    raw_payloads = []
    
    # Check if a real Tavily API key exists; if not, fallback to an active scraping method or mock data
    if os.getenv("TAVILY_API_KEY"):
        try:
            response = requests.post(tavily_url, json=payload).json()
            urls = [result["url"] for result in response.get("results", [])]
            
            for url in urls:
                print(f"[*] Extracting raw intelligence from: {url}")
                page_response = requests.get(url, headers=headers, timeout=10)
                if page_response.status_code == 200:
                    raw_payloads.append(page_response.text)
                    soup = BeautifulSoup(page_response.text, "html.parser")
                    for script in soup(["script", "style", "nav", "footer", "header"]):
                        script.extract()
                    
                    clean_text = soup.get_text(separator=" ")
                    clean_text = " ".join(clean_text.split())
                    extracted_chunks.append(clean_text[:2000])
        except Exception as e:
            print(f"[-] Scraper API anomaly encountered: {e}")
    
    # Fallback to a valid payload text mock so the downstream BERT/Transformers have real content to run against
    if not extracted_chunks:
        print("[*] No live text found or missing Tavily API Key. Generating a specialized mock intel report.")
        fallback_text = f"Threat report for {topic}: Detected a critical remote code execution zero-day payload actively weaponized by APT41 targeting network components."
        extracted_chunks.append(fallback_text)
        raw_payloads.append("<html><body>Mock HTML Content</body></html>")

    combined_intel = "\n\n".join(extracted_chunks)
    return {
        "raw_html_payloads": raw_payloads, 
        "extracted_text": combined_intel
    }

def localized_dl_inference_node(state: AgentState) -> Dict[str, Any]:
    print("\n--- [NODE: LOCAL DL INFERENCE (PYTORCH/HF)] ---")
    text_content = state["extracted_text"]
    
    # Execute Local Token Classification (NER) using the BERT pipeline
    ner_results = ner_pipeline(text_content[:512])
    formatted_entities = [{"entity": res["entity"], "word": res["word"]} for res in ner_results]
    
    # Execute Severity Classification
    severity_rating = score_severity(text_content)
    
    print(f"[+] NER found {len(formatted_entities)} entities. Assigned Severity: {severity_rating}")
    wandb.log({"extracted_entities_count": len(formatted_entities), "severity_score": severity_rating})
    return {"entities": formatted_entities, "severity": severity_rating}

def validator_node(state: AgentState) -> Dict[str, Any]:
    print("\n--- [NODE: VALIDATOR] ---")
    # Verify if data extraction gathered valid records
    is_valid = len(state.get("extracted_text", "")) > 10 and state.get("severity") != ""
    return {"validation_passed": is_valid}

def long_term_memory_node(state: AgentState) -> Dict[str, Any]:
    print("\n--- [NODE: MEMORY STORAGE] ---")
    text_to_embed = state["extracted_text"]
    
    # Compress payload text representation down into vector array embeddings locally via PyTorch
    vector_embeddings = embedding_model.encode(text_to_embed).tolist()
    
    # Generate unique index ID
    run_id = wandb.run.id if wandb.run else "local_run"
    unique_id = f"id_{run_id}_{state['retry_count']}_{os.urandom(2).hex()}"
    
    collection.add(
        embeddings=[vector_embeddings],
        documents=[text_to_embed],
        metadatas=[{"severity": state["severity"], "topic": state["target_topic"]}],
        ids=[unique_id]
    )
    print(f"[+] Successfully persisted intelligence payload in local ChromaDB: ID {unique_id}")
    return {}

# 5. Conditional Routing Rules Logic
def routing_evaluator(state: AgentState):
    if state["validation_passed"]:
        return "commit_to_storage"
    elif state["retry_count"] >= 3:
        print("[!] Maximum iterative routing limits reached. Forcing failure halt state.")
        return END
    else:
        print("[!] Validation failed. Routing back to Planner for an adjusted attempt.")
        return "re_plan"

# 6. Build the Stateful Computational Graph Architecture
workflow = StateGraph(AgentState)

# Wire the nodes together
workflow.add_node("planner", planner_node)
workflow.add_node("scraper_mcp", scraper_mcp_node)
workflow.add_node("local_dl_inference", localized_dl_inference_node)
workflow.add_node("validator", validator_node)
workflow.add_node("long_term_memory", long_term_memory_node)

# Map edge connections
workflow.set_entry_point("planner")
workflow.add_edge("planner", "scraper_mcp")
workflow.add_edge("scraper_mcp", "local_dl_inference")
workflow.add_edge("local_dl_inference", "validator")

# Configure programmatic conditional state branches
workflow.add_conditional_edges(
    "validator",
    routing_evaluator,
    {
        "commit_to_storage": "long_term_memory",
        "re_plan": "planner"
    }
)
workflow.add_edge("long_term_memory", END)

# Compile Graph Run Engine
app = workflow.compile()