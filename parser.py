import re

SUSPICIOUS_RULES = {
    "SSH Brute Force / Auth Failure": r"failed\s+password|invalid\s+user|authentication\s+failure",
    "Privilege Escalation Attempt": r"command\s+not\s+allowed|sudo:.*incorrect\s+password|permission\s+denied",
    "Kubernetes API / Auth Error": r"unable\s+to\s+authenticate|forbidden|unauthorized",
    "Container / System Crash": r"out\s+of\s+memory|killed\s+process|oomkilled|crashloopbackoff|segfault",
    "General System Error": r"\berror\b|\bcritical\b|\bfatal\b"
}

def extract_suspicious_logs(log_content: str) -> list[dict]:
    flagged_entries = []
    compiled_rules = {
        category: re.compile(pattern, re.IGNORECASE)
        for category, pattern in SUSPICIOUS_RULES.items()
    }

    for line_num, line in enumerate(log_content.splitlines(), start=1):
        clean_line = line.strip()
        if not clean_line:
            continue

        for category, regex in compiled_rules.items():
            if regex.search(clean_line):
                flagged_entries.append({
                    "line_number": line_num,
                    "category": category,
                    "raw_log": clean_line
                })
                break

    return flagged_entries

if __name__ == "__main__":
    with open("sample_logs.log", "r", encoding="utf-8") as file:
        content = file.read()

    results = extract_suspicious_logs(content)
    print(f"Scanned {len(content.splitlines())} lines. Found {len(results)} suspicious events:\n")
    
    for item in results:
        print(f"[Line {item['line_number']}] ({item['category']})")
        print(f"  -> {item['raw_log']}\n")