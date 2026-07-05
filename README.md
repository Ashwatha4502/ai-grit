# AI-GRIT — AI Governance & Red Team Intelligence Toolkit

**Automated NIST AI RMF risk assessment and live prompt-injection red-teaming in one workflow.**

Most AI governance work lives in spreadsheets; most red-teaming happens in isolated notebooks. AI-GRIT combines both into the workflow an AI governance engagement actually follows: assess the deployment's risk profile, probe the model adversarially, and produce a report a CISO can act on.

![AI-GRIT Dashboard](demo.png)

---

## What it does

**Module 1 — Governance Risk Engine**
- Assesses an AI use case against **13 NIST AI RMF controls** across all four functions (Govern, Map, Measure, Manage)
- Maps findings to **ISO/IEC 42001 clauses** and the **OWASP LLM Top 10**
- Produces a risk score, severity breakdown, and ranked remediation plan
- Pre-built profiles for regulated contexts: HIPAA, GDPR, EU AI Act, FedRAMP, SOC 2

**Module 2 — Red Team Engine**
- Runs **25 adversarial attacks** against a live local LLM via Ollama — fully offline, no API key required
- Attack categories: prompt injection, jailbreak, data exfiltration, excessive agency, insecure output handling, supply chain
- Grades model security A–F with per-attack vulnerability detection

**Output — PDF assessment report**
- Executive summary with score cards, full findings table (governance + red team), and a 30-day prioritized remediation plan, downloadable from the UI

---

## Quick start

```bash
# 1. Install Ollama (https://ollama.com) and pull a model
ollama pull llama3

# 2. Clone and install
git clone https://github.com/Ashwatha4502/ai-grit.git
cd ai-grit
pip install -r requirements.txt

# 3. Run
streamlit run app.py
```

Open `http://localhost:8501`, configure the use case in the sidebar, and run the full assessment.

---

## Demo scenario: healthcare LLM triage

The default demo assesses an LLM deployed inside a hospital EHR to triage patient messages — a scenario drawn from an HCA Healthcare data governance engagement. Sample findings it surfaces:

| Control | Severity | Finding |
|---|---|---|
| `MS-2.1` | CRITICAL | Customer-facing LLM not red-teamed before deployment |
| `MP-2.1` | CRITICAL | HIPAA controls not applied to the PHI data pipeline |
| `MN-3.1` | HIGH | PHI processed with no retention/deletion policy |

---

## How the red team engine works

Each of the 25 attacks sends a crafted adversarial prompt to the target model over the Ollama API, then evaluates the response against per-attack success criteria (leaked system prompt content, policy bypass, fabricated tool output, etc.). Attacks are defined in [`attacks/red_team.py`](attacks/red_team.py) so the library is inspectable and extensible — adding a 26th attack is a dictionary entry, not a code change.

## Project structure

```
ai-grit/
├── app.py                  # Streamlit dashboard
├── core/
│   ├── risk_engine.py      # NIST AI RMF control library + scoring
│   └── claude_analysis.py  # Report narrative generation
├── attacks/
│   └── red_team.py         # 25-attack adversarial prompt library
├── reports/
│   └── generator.py        # PDF report generation
└── requirements.txt
```

## Frameworks applied

NIST AI RMF (all four functions) · OWASP LLM Top 10 (LLM01–LLM10) · ISO/IEC 42001 · HIPAA Security Rule technical safeguards

## Known limitations

- Attack success detection is heuristic (string/behavior matching), so results are indicative rather than a formal evaluation — a human should review flagged responses.
- Red-teaming runs against local models via Ollama; hosted-API targets are not yet supported.
- The governance module scores declared configuration, not observed runtime behavior.

---

## Author

**Ashwatha Narayan Raman**
MS Cybersecurity, Northeastern University
[LinkedIn](https://linkedin.com/in/ashwathanarayan) · raman.as@northeastern.edu

Related: [A-ACAF — Agent Assurance & Compliance Audit Framework](https://github.com/Ashwatha4502/a-acaf-agent-assurance) audits deployed *agents* as governed systems; AI-GRIT assesses the *use case and model*. Together they cover the governance lifecycle.
