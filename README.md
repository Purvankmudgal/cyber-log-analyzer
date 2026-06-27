# CyberArk Access Log Analyzer

A Python-based cybersecurity automation project that analyzes privileged access logs and flags suspicious activity patterns. This project is designed as a portfolio-ready GitHub repository for roles in cybersecurity analytics, SOC operations, and automation.

## Features
- Parses CSV-based privileged access logs
- Detects repeated failed login attempts
- Flags after-hours privileged access
- Identifies users accessing multiple target systems in a short time
- Generates suspicious-events and user-summary CSV outputs
- Creates a console summary for fast review

## Project Structure
```
cyberark-access-log-analyzer/
├── data/
│   └── cyberark_sample_logs.csv
├── docs/
│   └── project_overview.md
├── output/
│   ├── suspicious_events.csv
│   └── user_summary.csv
├── src/
│   └── analyze_logs.py
├── requirements.txt
└── README.md
```

## Tech Stack
- Python
- pandas
- datetime

## Sample Use Case
This project simulates a privileged access monitoring workflow where security analysts need to identify risky behavior from access logs. It can be adapted for CyberArk-like vault access, PAM reviews, or SOC alert enrichment.

## Detection Rules
1. 3 or more failed logins by the same user
2. Privileged access outside business hours (before 08:00 or after 20:00)
3. Access to 3 or more different target systems by the same user in one day

## How to Run
```bash
pip install -r requirements.txt
python src/analyze_logs.py
```

## Output Files
- `output/suspicious_events.csv` — all flagged events
- `output/user_summary.csv` — user-level suspicious activity summary

## Resume / LinkedIn Description
Built a Python-based privileged access log analyzer to detect failed login patterns, off-hours access, and abnormal multi-system access behavior from security logs using pandas.
