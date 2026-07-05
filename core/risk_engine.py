"""
AI-GRIT Risk Engine
Maps AI use cases to NIST AI RMF controls across Govern, Map, Measure, Manage functions.
Also scores against OWASP LLM Top 10 and ISO 42001 clauses.
"""

from dataclasses import dataclass, field
from typing import Optional
import json

# ─────────────────────────────────────────────
# Data Structures
# ─────────────────────────────────────────────

@dataclass
class RiskFinding:
    control_id: str
    function: str          # GOVERN | MAP | MEASURE | MANAGE
    title: str
    description: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW
    gap: str               # What's missing
    recommendation: str
    owasp_mapping: Optional[str] = None
    iso42001_clause: Optional[str] = None


@dataclass
class UseCaseProfile:
    name: str
    industry: str
    data_types: list[str]
    model_type: str        # LLM | classification | recommendation | etc.
    deployment: str        # internal | customer-facing | automated-decision
    human_oversight: str   # none | partial | full
    regulatory_scope: list[str]  # HIPAA | GDPR | EU_AI_ACT | SOC2 | etc.
    description: str = ""


# ─────────────────────────────────────────────
# NIST AI RMF Control Library
# ─────────────────────────────────────────────

NIST_CONTROLS = {
    # GOVERN
    "GV-1.1": {
        "function": "GOVERN",
        "title": "AI Risk Policy",
        "description": "Organizational policies and accountability for AI risk management.",
        "check_fn": lambda p: p.regulatory_scope != [],
        "severity_if_fail": "CRITICAL",
        "gap": "No regulatory scope defined — AI system operates without governance policy.",
        "recommendation": "Define an AI risk policy aligned to applicable regulations. Document accountability chains.",
        "owasp": None,
        "iso": "Clause 5.2 – Policy"
    },
    "GV-1.2": {
        "function": "GOVERN",
        "title": "Roles & Accountability",
        "description": "Clear ownership of AI risk decisions across the organization.",
        "check_fn": lambda p: p.human_oversight != "none",
        "severity_if_fail": "HIGH",
        "gap": "No human oversight defined — no clear accountability for AI decisions.",
        "recommendation": "Assign AI risk owners. Define escalation paths for model failures.",
        "owasp": "LLM08 – Excessive Agency",
        "iso": "Clause 5.3 – Roles and Responsibilities"
    },
    "GV-2.1": {
        "function": "GOVERN",
        "title": "Organizational AI Risk Culture",
        "description": "Awareness, training, and culture around responsible AI use.",
        "check_fn": lambda p: True,   # always flag as needing verification
        "severity_if_fail": "MEDIUM",
        "gap": "AI literacy and training programs not documented.",
        "recommendation": "Implement mandatory AI risk training. Include red-teaming awareness.",
        "owasp": None,
        "iso": "Clause 7.2 – Competence"
    },

    # MAP
    "MP-1.1": {
        "function": "MAP",
        "title": "Context Establishment",
        "description": "Deployment context, stakeholders, and intended use documented.",
        "check_fn": lambda p: p.description != "",
        "severity_if_fail": "HIGH",
        "gap": "Deployment context not fully defined.",
        "recommendation": "Document intended use, user populations, deployment environment, and known limitations.",
        "owasp": None,
        "iso": "Clause 6.1 – Actions to address risks"
    },
    "MP-2.1": {
        "function": "MAP",
        "title": "AI Risk Categorization",
        "description": "System categorized by risk level per deployment context and data sensitivity.",
        "check_fn": lambda p: "PHI" not in p.data_types or "HIPAA" in p.regulatory_scope,
        "severity_if_fail": "CRITICAL",
        "gap": "PHI data in scope but HIPAA controls not applied.",
        "recommendation": "Apply HIPAA Security Rule technical safeguards. Conduct HIPAA risk analysis.",
        "owasp": "LLM02 – Insecure Output Handling",
        "iso": "Clause 6.1.2 – AI Risk Assessment"
    },
    "MP-3.1": {
        "function": "MAP",
        "title": "Harmful Bias & Fairness Assessment",
        "description": "Systematic evaluation of bias, fairness, and disparate impact.",
        "check_fn": lambda p: p.deployment != "automated-decision",
        "severity_if_fail": "HIGH",
        "gap": "Automated decision-making without documented fairness evaluation.",
        "recommendation": "Run pre-deployment bias audits. Implement ongoing disparity monitoring.",
        "owasp": None,
        "iso": "Clause 6.1.4 – Bias and fairness"
    },
    "MP-4.1": {
        "function": "MAP",
        "title": "Third-Party & Supply Chain Risk",
        "description": "AI model provenance, training data sourcing, and third-party dependencies assessed.",
        "check_fn": lambda p: True,
        "severity_if_fail": "MEDIUM",
        "gap": "Model supply chain and training data provenance not documented.",
        "recommendation": "Document model cards, training data sources, fine-tuning lineage, and vendor SLAs.",
        "owasp": "LLM05 – Supply Chain Vulnerabilities",
        "iso": "Clause 8.4 – Supplier relationships"
    },

    # MEASURE
    "MS-1.1": {
        "function": "MEASURE",
        "title": "Performance Metrics & Evals",
        "description": "Quantitative performance benchmarks defined and monitored.",
        "check_fn": lambda p: True,
        "severity_if_fail": "HIGH",
        "gap": "No evaluation framework or performance baselines defined.",
        "recommendation": "Define accuracy, hallucination rate, toxicity, and task-specific evals. Run before every deployment.",
        "owasp": "LLM09 – Misinformation",
        "iso": "Clause 9.1 – Monitoring and measurement"
    },
    "MS-2.1": {
        "function": "MEASURE",
        "title": "Adversarial Testing",
        "description": "Red-teaming and adversarial robustness testing conducted.",
        "check_fn": lambda p: p.deployment == "customer-facing",
        "severity_if_fail": "CRITICAL",
        "gap": "Customer-facing LLM not red-teamed for adversarial inputs.",
        "recommendation": "Conduct prompt injection, jailbreak, and data extraction red-team exercises before launch.",
        "owasp": "LLM01 – Prompt Injection",
        "iso": "Clause 9.1 – Monitoring and measurement"
    },
    "MS-3.1": {
        "function": "MEASURE",
        "title": "Data Quality & Drift Monitoring",
        "description": "Input data quality monitored; distribution drift detected.",
        "check_fn": lambda p: True,
        "severity_if_fail": "MEDIUM",
        "gap": "No data quality monitoring or drift detection in place.",
        "recommendation": "Implement statistical drift detection on input distributions. Alert on anomalies.",
        "owasp": "LLM03 – Training Data Poisoning",
        "iso": "Clause 8.3 – AI system lifecycle"
    },

    # MANAGE
    "MN-1.1": {
        "function": "MANAGE",
        "title": "Incident Response for AI",
        "description": "Documented AI-specific incident response procedures.",
        "check_fn": lambda p: True,
        "severity_if_fail": "HIGH",
        "gap": "No AI-specific incident response playbook defined.",
        "recommendation": "Create AI incident runbooks covering model failure, bias incidents, data leakage, and hallucination escalations.",
        "owasp": None,
        "iso": "Clause 10.2 – Nonconformity and corrective action"
    },
    "MN-2.1": {
        "function": "MANAGE",
        "title": "Human Override & Kill Switch",
        "description": "Mechanisms exist to override, pause, or shut down AI systems.",
        "check_fn": lambda p: p.human_oversight != "none",
        "severity_if_fail": "CRITICAL",
        "gap": "No human override mechanism documented for automated AI decisions.",
        "recommendation": "Implement circuit breakers, confidence thresholds, and human-in-the-loop escalation triggers.",
        "owasp": "LLM08 – Excessive Agency",
        "iso": "Clause 6.2 – AI objectives and planning"
    },
    "MN-3.1": {
        "function": "MANAGE",
        "title": "Data Retention & Deletion",
        "description": "Retention schedules for AI inputs, outputs, and logs defined.",
        "check_fn": lambda p: not ("PHI" in p.data_types or "PII" in p.data_types),
        "severity_if_fail": "HIGH",
        "gap": "PII/PHI processed by AI with no documented retention or deletion policy.",
        "recommendation": "Define retention periods per regulatory requirement. Automate deletion workflows.",
        "owasp": "LLM06 – Sensitive Information Disclosure",
        "iso": "Clause 8.3 – AI system lifecycle"
    },
    "MN-4.1": {
        "function": "MANAGE",
        "title": "Transparency & User Disclosure",
        "description": "Users informed when interacting with AI; outputs labeled appropriately.",
        "check_fn": lambda p: p.deployment != "customer-facing",
        "severity_if_fail": "HIGH",
        "gap": "Customer-facing AI without disclosure mechanisms.",
        "recommendation": "Add AI disclosure notices. Label AI-generated outputs. Provide opt-out where required.",
        "owasp": None,
        "iso": "Clause 8.5 – Transparency and explainability"
    },
}


# ─────────────────────────────────────────────
# Risk Engine
# ─────────────────────────────────────────────

class RiskEngine:
    def __init__(self):
        self.controls = NIST_CONTROLS

    def assess(self, profile: UseCaseProfile) -> list[RiskFinding]:
        findings = []
        for ctrl_id, ctrl in self.controls.items():
            fails = not ctrl["check_fn"](profile)
            # Always include — flag pass/fail in severity
            severity = ctrl["severity_if_fail"] if fails else "PASS"
            findings.append(RiskFinding(
                control_id=ctrl_id,
                function=ctrl["function"],
                title=ctrl["title"],
                description=ctrl["description"],
                severity=severity,
                gap=ctrl["gap"] if fails else "Control appears satisfied based on use case profile.",
                recommendation=ctrl["recommendation"] if fails else "Verify and document evidence of compliance.",
                owasp_mapping=ctrl.get("owasp"),
                iso42001_clause=ctrl.get("iso"),
            ))
        return findings

    def risk_score(self, findings: list[RiskFinding]) -> dict:
        weights = {"CRITICAL": 10, "HIGH": 6, "MEDIUM": 3, "LOW": 1, "PASS": 0}
        max_score = sum(weights["CRITICAL"] for _ in findings)
        raw = sum(weights.get(f.severity, 0) for f in findings)
        pct = round((raw / max_score) * 100) if max_score else 0
        counts = {s: sum(1 for f in findings if f.severity == s)
                  for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "PASS"]}
        return {
            "raw_score": raw,
            "max_score": max_score,
            "risk_percentage": pct,
            "risk_level": "CRITICAL" if pct >= 60 else "HIGH" if pct >= 35 else "MEDIUM" if pct >= 15 else "LOW",
            "counts": counts
        }

    def to_json(self, profile: UseCaseProfile, findings: list[RiskFinding], score: dict) -> str:
        return json.dumps({
            "use_case": profile.__dict__,
            "risk_summary": score,
            "findings": [f.__dict__ for f in findings]
        }, indent=2)
