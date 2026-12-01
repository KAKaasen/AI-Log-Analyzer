import streamlit as st
from parser import extract_suspicious_logs
from analyzer import analyze_logs_with_ai

st.set_page_config(
    page_title="AI Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AI Linux & Kubernetes Log Analyzer")
st.markdown("Scan server and cluster logs locally, filter anomalies, and generate plain-English security reports using **Ollama**.")

# Sidebar configuration
with st.sidebar:
    st.header("⚙️ Settings")
    model_name = st.text_input("Ollama Model", value="llama3.2")
    input_mode = st.radio(
        "Select Log Source:",
        ["Use Built-in Sample Logs", "Upload Custom Log File"]
    )
    st.divider()
    st.caption("100% Local Processing • Python + Ollama + Streamlit")

log_content = ""

if input_mode == "Upload Custom Log File":
    uploaded_file = st.file_uploader("Upload a .log or .txt file", type=["log", "txt"])
    if uploaded_file is not None:
        log_content = uploaded_file.read().decode("utf-8", errors="replace")
else:
    try:
        with open("sample_logs.log", "r", encoding="utf-8") as f:
            log_content = f.read()
    except FileNotFoundError:
        st.error("sample_logs.log not found in project folder.")

if log_content:
    total_lines = len(log_content.splitlines())
    flagged_events = extract_suspicious_logs(log_content)
    unique_categories = len(set(item["category"] for item in flagged_events))

    # Top Metrics Row
    col1, col2, col3 = st.columns(3)
    col1.metric("Total Lines Scanned", total_lines)
    col2.metric("Suspicious Events Flagged", len(flagged_events))
    col3.metric("Threat Categories Detected", unique_categories)

    st.divider()

    left_col, right_col = st.columns([1, 1])

    with left_col:
        st.subheader("🔍 Pre-Filtered Suspicious Logs")
        if flagged_events:
            st.dataframe(flagged_events, use_container_width=True, hide_index=True)
        else:
            st.success("No suspicious events matched the filter rules.")

        with st.expander("View Raw Log File"):
            st.code(log_content, language="text")

    with right_col:
        st.subheader("🤖 AI Security Analysis")
        if flagged_events:
            if st.button("Generate AI Security Report", type="primary", use_container_width=True):
                with st.spinner(f"Analyzing {len(flagged_events)} events locally with {model_name}..."):
                    report = analyze_logs_with_ai(flagged_events, model=model_name)
                    st.session_state["ai_report"] = report

            if "ai_report" in st.session_state:
                st.markdown(st.session_state["ai_report"])
                st.download_button(
                    label="📥 Download Security Report (.md)",
                    data=st.session_state["ai_report"],
                    file_name="security_analysis_report.md",
                    mime="text/markdown",
                    use_container_width=True
                )
        else:
            st.info("No suspicious events to analyze.")