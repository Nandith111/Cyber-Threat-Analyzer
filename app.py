import os
# pyrefly: ignore [missing-import]
import streamlit as st
import pandas as pd
import altair as alt
import chromadb
from dotenv import load_dotenv
from agent import app as agent_graph  # Import the compiled LangGraph workflow

load_dotenv()

# Page configuration
st.set_page_config(page_title="Threat Intelligence Portal", layout="wide", initial_sidebar_state="expanded")

with st.sidebar:
    st.header("⚙️ System Status")
    st.info(f"**LLM Engine:** {os.getenv('PRIMARY_MODEL', 'gemini-1.5-pro')}")
    try:
        db = chromadb.PersistentClient(path=os.getenv("CHROMA_DB_PATH", "./chroma_db"))
        st.success("🟢 Vector DB: Connected")
    except:
        st.error("🔴 Vector DB: Disconnected")
    st.markdown("---")
    st.markdown("This platform autonomously scrapes and analyzes threat intelligence payloads using deep learning and LangGraph agents.")

st.title("🛡️ Autonomous Agentic Threat Intelligence Platform")
st.caption("Powered by LangGraph, Gemini, PyTorch Transformers, and ChromaDB")

# Database Connection Helper
def get_chroma_data():
    try:
        client = chromadb.PersistentClient(path=os.getenv("CHROMA_DB_PATH", "./chroma_db"))
        collection = client.get_collection(name="threat_intelligence_memory")
        results = collection.get()
        
        if not results or not results['ids']:
            return pd.DataFrame()
            
        # Parse records into a clean dataframe format
        parsed_data = []
        for i in range(len(results['ids'])):
            parsed_data.append({
                "ID": results['ids'][i],
                "Topic": results['metadatas'][i].get('topic', 'N/A'),
                "Severity": results['metadatas'][i].get('severity', 'UNKNOWN'),
                "Extracted Intelligence Summary": results['documents'][i]
            })
        return pd.DataFrame(parsed_data)
    except Exception as e:
        st.error(f"Error reading from ChromaDB: {e}")
        return pd.DataFrame()

# Create Layout Tabs
tab_search, tab_results = st.tabs(["🚀 Initiate Research Task", "📊 Threat Intelligence Library"])

# TAB 1: SEARCH & BACKGROUND EXECUTION
with tab_search:
    st.subheader("Launch Autonomous Research Loop")
    
    # Live Metrics Dashboard
    df = get_chroma_data()
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Total Records Analyzed", len(df) if not df.empty else 0)
    with col2:
        critical_count = len(df[df['Severity'] == 'CRITICAL']) if not df.empty else 0
        st.metric("Critical Threats Found", critical_count)
    with col3:
        unique_topics = df['Topic'].nunique() if not df.empty else 0
        st.metric("Unique Topics Tracked", unique_topics)
        
    st.divider()
    
    st.write("Enter a target topic below or select a quick-search preset. The agent will autonomously plan search queries, scrape matching sources, classify vulnerabilities, and store the results.")
    
    # Preset Quick Searches
    preset_cols = st.columns(4)
    preset_topics = ["APT41 Zero-Day", "Latest Ransomware", "Log4j Vulnerabilities", "Supply Chain Attacks"]
    
    selected_preset = ""
    for i, preset in enumerate(preset_topics):
        if preset_cols[i].button(preset, use_container_width=True):
            selected_preset = preset
            
    # User inputs target threat topic
    target_topic = st.text_input("Target Threat Topic / Malicious Actor:", value=selected_preset, placeholder="e.g., APT41 Zero-Day exploits")
    
    if st.button("Start Production Research Pipeline", type="primary"):
        if not target_topic.strip():
            st.warning("Please specify a threat topic before initiating the pipeline.")
        else:
            # Setting up execution state
            initial_state = {
                "target_topic": target_topic,
                "raw_html_payloads": [],
                "extracted_text": "",
                "entities": [],
                "severity": "",
                "validation_passed": False,
                "retry_count": 0
            }
            
            # Simulated UI progress step log matching LangGraph workflow execution
            with st.status("Agent Executing Tasks...", expanded=True) as status:
                st.write("🧠 [Node: Planner] Consulting Gemini for collection strategy...")
                # Note: In a live network context, you can append internal print signals to trace this dynamically.
                
                st.write("🌐 [Node: Scraper MCP] Querying Tavily API and extracting page texts via BeautifulSoup4...")
                
                st.write("⚡ [Node: Local DL Inference] Executing specialized PyTorch NER and RoBERTa models...")
                
                st.write("🔍 [Node: Validator] Checking data lineage integrity and confidence boundaries...")
                
                # Invoke the actual LangGraph compiled engine execution thread
                try:
                    final_output = agent_graph.invoke(initial_state)
                    st.write("💾 [Node: Memory Storage] Vectorizing payloads and writing data matrix to ChromaDB...")
                    status.update(label="Research Task Completed Successfully!", state="complete", expanded=False)
                    st.success(f"Successfully cataloged threat analysis for '{target_topic}'!")
                except Exception as pipeline_error:
                    status.update(label="Pipeline Execution Aborted", state="error")
                    st.error(f"An error occurred during agent processing: {pipeline_error}")

# TAB 2: DATA EXPLORER & RESULTS VIEW
with tab_results:
    st.subheader("Stored Intelligence Records")
    
    col1, col2 = st.columns([8, 1])
    with col1:
        st.write("Below are the historical threat intelligence profiles structured and saved inside your local ChromaDB vector store.")
    with col2:
        if st.button("Refresh Library", use_container_width=True):
            st.rerun()
            
    df = get_chroma_data()
    
    if df.empty:
        st.info("No threat intelligence packages found in local memory yet. Initiate a search in Tab 1 to gather data.")
    else:
        # Charts Row
        st.markdown("### 📈 Threat Analytics")
        chart_col1, chart_col2 = st.columns(2)
        
        with chart_col1:
            severity_counts = df['Severity'].value_counts().reset_index()
            severity_counts.columns = ['Severity', 'Count']
            
            # Custom color scale based on Severity
            color_scale = alt.Scale(
                domain=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'],
                range=['#ff4b4b', '#ffa421', '#ffe312', '#21c354', '#808495']
            )
            
            bar_chart = alt.Chart(severity_counts).mark_bar().encode(
                x=alt.X('Severity', sort=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']),
                y='Count',
                color=alt.Color('Severity', scale=color_scale, legend=None),
                tooltip=['Severity', 'Count']
            ).properties(title="Distribution by Severity", height=300)
            
            st.altair_chart(bar_chart, use_container_width=True)
            
        with chart_col2:
            topic_counts = df['Topic'].value_counts().reset_index()
            topic_counts.columns = ['Topic', 'Count']
            topic_counts = topic_counts.head(10)
            
            pie_chart = alt.Chart(topic_counts).mark_arc(innerRadius=50).encode(
                theta=alt.Theta(field="Count", type="quantitative"),
                color=alt.Color(field="Topic", type="nominal", legend=alt.Legend(title="Topics")),
                tooltip=['Topic', 'Count']
            ).properties(title="Top Tracked Topics", height=300)
            
            st.altair_chart(pie_chart, use_container_width=True)
        
        st.divider()
        st.markdown("### 📋 Intelligence Library")
        
        # Display filtering capabilities based on severity
        filter_col1, filter_col2 = st.columns([1, 2])
        with filter_col1:
            severity_filter = st.multiselect("Filter by Severity Rating:", options=df["Severity"].unique(), default=df["Severity"].unique())
        with filter_col2:
            search_filter = st.text_input("🔍 Search within records:", placeholder="Keyword search...")
            
        filtered_df = df[df["Severity"].isin(severity_filter)]
        if search_filter:
            filtered_df = filtered_df[filtered_df['Extracted Intelligence Summary'].str.contains(search_filter, case=False, na=False) | filtered_df['Topic'].str.contains(search_filter, case=False, na=False)]
        
        # Use expanders for better readability instead of raw dataframe
        for idx, row in filtered_df.iterrows():
            severity_emoji = "🔴" if row["Severity"] == "CRITICAL" else "🟠" if row["Severity"] == "HIGH" else "🟡" if row["Severity"] == "MEDIUM" else "🟢"
            with st.expander(f"{severity_emoji} **{row['Severity']}** | {row['Topic']} (ID: `{row['ID']}`)", expanded=False):
                st.markdown(f"**Extracted Intelligence:**")
                st.info(row['Extracted Intelligence Summary'])