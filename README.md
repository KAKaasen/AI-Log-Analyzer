\# AI Log Analyzer



A local security and infrastructure log triage tool built with \*\*Python\*\*, \*\*Ollama\*\* (`llama3.2`), and \*\*Streamlit\*\*. It filters suspicious Linux and Kubernetes log lines locally, sends only flagged events to a local LLM, and presents plain-English explanations, severity ratings, and remediation steps in a browser dashboard.



\## Architecture



```text

Log File (.log / .txt)

\&#x20;      │

\&#x20;      ▼

\\\[1] Regex Pre-Filter (parser.py)

\&#x20;      │  Extracts and categorizes high-signal lines with line numbers

\&#x20;      ▼

\\\[2] Local LLM Triage (analyzer.py + Ollama)

\&#x20;      │  Generates plain-English explanations, severity \\\& next steps

\&#x20;      ▼

\\\[3] Interactive Dashboard (app.py + Streamlit)

\&#x20;         Displays metrics, flagged entries, report view \\\& .md download




Key Features

Local-First \& Private: Uses Ollama (llama3.2) on your machine so log data does not need to leave your environment.



Noise Reduction via Pre-Filtering: Regex rules in parser.py catch SSH authentication failures, privilege escalation attempts, Kubernetes API/auth errors, container/memory crashes, and system errors before invoking the LLM.



Actionable AI Summaries: analyzer.py produces a short executive summary plus an event-by-event breakdown with severity levels and recommended actions.



Browser UI \& Export: app.py provides metric cards, a flagged-log table, raw log inspection, and one-click Markdown report download.



Project Structure

parser.py — Regex rule definitions and extract\_suspicious\_logs() function returning line numbers, categories, and raw log lines.



analyzer.py — Formats flagged entries and calls ollama.chat() to generate the structured security report.



app.py — Streamlit web interface for testing sample logs or uploading custom .log/.txt files.



sample\_logs.log — Sample Linux and Kubernetes log file mixing normal activity and suspicious events.



day2\_sample\_report.md — Sample AI report generated during Day 2 testing.





Key Features

Local-First \& Private: Uses Ollama (llama3.2) on your machine so log data does not need to leave your environment.



Noise Reduction via Pre-Filtering: Regex rules in parser.py catch SSH authentication failures, privilege escalation attempts, Kubernetes API/auth errors, container/memory crashes, and system errors before invoking the LLM.



Actionable AI Summaries: analyzer.py produces a short executive summary plus an event-by-event breakdown with severity levels and recommended actions.



Browser UI \& Export: app.py provides metric cards, a flagged-log table, raw log inspection, and one-click Markdown report download.



Project Structure

parser.py — Regex rule definitions and extract\_suspicious\_logs() function returning line numbers, categories, and raw log lines.



analyzer.py — Formats flagged entries and calls ollama.chat() to generate the structured security report.



app.py — Streamlit web interface for testing sample logs or uploading custom .log/.txt files.



sample\_logs.log — Sample Linux and Kubernetes log file mixing normal activity and suspicious events.



day2\_sample\_report.md — Sample AI report generated during Day 2 testing.







Current Limitations \& Planned Evolution

Regex Blind Spots: Simple pattern matching can miss novel attack phrasing or misclassify substrings without context.



LLM Review Required: Local models can occasionally over- or under-estimate severity, so outputs should guide investigation rather than replace human review.



Next Steps: Add structured JSON/Kubernetes audit log parsing, expand Kubernetes failure-mode rules, and add dashboard visualizations.





\#### Detailed Explanation of the `README.md`

\* \*\*Header \& Summary:\*\* States what the tool does and which stack powers it upfront so anyone landing on your GitHub repo immediately understands the value.

\* \*\*ASCII Architecture Diagram:\*\* Shows the three-stage data pipeline (`parser.py` $\\rightarrow$ `analyzer.py` $\\rightarrow$ `app.py`), making your design decisions visual without needing external image files yet.

\* \*\*Key Features \& Project Structure:\*\* Maps every file in your folder to its responsibility so you—or a reviewer—can navigate the repo quickly.

\* \*\*Setup \& Usage:\*\* Documents the exact Windows commands (`venv\\Scripts\\activate`, `python ...`, `streamlit run app.py`) needed to reproduce your setup.

\* \*\*Limitations \& Next Steps:\*\* Explicitly notes regex and LLM caveats while setting up your upcoming Kubernetes upgrades.



\---



\### Step 2: Add a `.gitignore` File (Important Before Pushing!)



Right now you have a `venv/` folder containing thousands of installed library files. You should \*\*not\*\* upload `venv/` to GitHub. Create a `.gitignore` file so Git ignores virtual environments and cache files:



```cmd

notepad .gitignore

