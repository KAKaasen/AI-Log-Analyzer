import ollama
from parser import extract_suspicious_logs

SYSTEM_PROMPT = """You are a Senior Linux and Kubernetes Security Analyst.
Review the flagged log entries and produce a structured security report containing:

1. **Executive Security Summary**: A 2-3 sentence overview of the overall threat level and system health.
2. **Event-by-Event Breakdown**: For each flagged log entry, provide:
   - **Line & Category**: The line number and detected category.
   - **Plain-English Explanation**: Clearly explain what happened so a non-technical manager can understand.
   - **Severity**: Rate as Low, Medium, High, or Critical.
   - **Recommended Action**: 1-2 concrete steps to fix or investigate the issue.
"""

def analyze_logs_with_ai(flagged_entries: list[dict], model: str = "llama3.2") -> str:
    if not flagged_entries:
        return "No suspicious log entries detected. System appears healthy."

    # Format the parsed dictionaries into a clean text block for the LLM
    formatted_logs = "\n".join(
        f"- [Line {item['line_number']}] ({item['category']}): {item['raw_log']}"
        for item in flagged_entries
    )

    user_message = f"Please analyze these {len(flagged_entries)} suspicious log entries:\n\n{formatted_logs}"

    response = ollama.chat(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_message}
        ]
    )

    return response["message"]["content"]

if __name__ == "__main__":
    with open("sample_logs.log", "r", encoding="utf-8") as file:
        log_content = file.read()

    suspicious_events = extract_suspicious_logs(log_content)
    print(f"Sending {len(suspicious_events)} suspicious events to Ollama (llama3.2) for analysis...\n")
    print("=" * 60)

    report = analyze_logs_with_ai(suspicious_events)
    print(report)
    print("=" * 60)

    # Save a copy of the report for your documentation
    with open("day2_sample_report.md", "w", encoding="utf-8") as out_file:
        out_file.write(report)
    print("\nSaved output to day2_sample_report.md!")