# SENTINEL

A single-agent AI security system that reads Windows Security Event Log entries, filters them by complexity (EGATS), sends them to an LLM (Groq / Llama 3.3 70B) for threat analysis, and independently verifies every AI claim against raw log evidence before alerting or acting.

Built to test five documented weaknesses of LLM-based security agents — poor raw-log threat hunting, AI hallucination, task-complexity failure, unreliable retrieval, and prompt-injection/memory poisoning — plus a sixth, found empirically during testing: the LLM can cite real evidence and still under-call its severity. This led to a deterministic, code-level hard-rule override that doesn't depend on the AI's own judgment.

## What it does

1. **Reads** real Windows Security Event Log entries (`windows_log_reader.py`)
2. **Scores** log complexity and filters accordingly, so the AI isn't overwhelmed (`egats.py`)
3. **Analyses** the filtered logs using an LLM via the Groq API (`claude_agent.py`)
4. **Checks a hard-coded rule** — e.g. 3+ failed logons within 60 seconds forces at least "medium" severity, regardless of what the AI concluded (`hard_rules.py`)
5. **Verifies** the AI's claim against the raw, unfiltered log text before allowing an alert through (`safety/verifier.py`)
6. **Responds**, with three actions once a threat is confirmed (`prevention.py`):
   - Queues an account lockout that requires explicit operator confirmation (y/n) — never executes automatically
   - Automatically blocks the source IP via Windows Firewall, when one is present in the log
   - Automatically issues an alert
7. **Saves** a timestamped report and repeats on a schedule under continuous monitoring (`monitor.py`)

A Tkinter dashboard (`dashboard.py`) exposes the same live pipeline with a GUI.

## Why it's built this way

Four research sources documented specific failure modes in LLM-based security agents — see the full report for citations. Each gap maps to one module:

| Gap | Response |
| --- | --- |
| Poor open-ended threat hunting on raw logs | `egats.py` filters before the AI ever sees the logs |
| AI hallucination / false claims | `safety/verifier.py` requires literal evidence before any alert |
| Task-complexity failure | `egats.py`'s 0–100 scoring and SIMPLE/MEDIUM/COMPLEX strategy |
| Unreliable context retrieval | `memory/state_store.py` uses named slots instead of fuzzy RAG |
| Prompt-injection / memory poisoning | `memory/state_store.py`'s `check_for_injection` and trust-level tagging |
| **AI severity under-call** (found during this project's own testing, not from prior literature) | `hard_rules.py` — a deterministic override that forces escalation for known attack signatures, independent of the AI's own verdict |

## Status and honest limitations

This is a personal/academic project, tested on real Windows logs, a hand-written sample log with a simulated attack, two isolated unit tests, and a live controlled brute-force attack against a disposable test account on the same machine. No formal precision/recall benchmark has been run against a labelled dataset.

Known open items:
- The hard-rule override has been unit-tested but not yet re-verified end-to-end inside a live monitoring run against a fresh attack.
- IP-blocking is implemented but has not been demonstrated against a genuine remote attacker IP on the same machine SENTINEL monitors.
- Detection is limited to the Windows Security Event Log; network, antivirus, and application logs are not read.

Full write-up, including the AI severity under-call finding and all test evidence: **[link your IEEE report / PDF export here]**

## Setup

1. Clone this repo
2. `pip install -r requirements.txt` *(if you don't have one yet, list: `groq`, `python-dotenv`, `pywin32`, `plyer`)*
3. Create a `.env` file in the project root with:
   ```
   GROQ_API_KEY=your_key_here
   ```
4. Run as Administrator (required to read the Windows Security Event Log):
   ```
   python main.py
   ```
   or
   ```
   python dashboard.py
   ```

`.env` and `reports/*.txt` are excluded via `.gitignore` and are never committed.

## Project structure

```
sentinel_agent/
├── agents/
│   ├── claude_agent.py       # Sends logs to the LLM via Groq
│   ├── egats.py               # Complexity scoring and filtering
│   └── windows_log_reader.py  # Reads the Windows Security Event Log
├── safety/
│   ├── verifier.py             # Evidence-based claim verification
│   ├── resolver.py             # Legacy keyword-triggered responses
│   └── notifier.py             # Desktop popup notifications
├── memory/
│   └── state_store.py          # Named-slot memory, provenance, injection detection
├── logs/                       # Sample and demo logs for testing
├── hard_rules.py                # Deterministic severity override
├── prevention.py                 # Account lock / IP block / alert
├── monitor.py                    # Pipeline orchestration
├── dashboard.py                   # Tkinter GUI
├── main.py                        # Entry point
├── test_verifier.py
└── test_gap5.py
```

## Disclaimer

This project is for educational and research purposes. All testing was performed on personal hardware/VMs, against disposable test accounts, with no production systems or third-party targets involved.
