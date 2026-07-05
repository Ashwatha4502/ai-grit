"""
AI-GRIT — Claude Intelligence Layer
Uses Claude to generate contextual, narrative-quality analysis of governance
and red team findings. This is what separates a spreadsheet from a real report.
"""

import anthropic
import json
from core.risk_engine import RiskFinding, UseCaseProfile
from attacks.red_team import AttackResult


def _build_context(
    profile: UseCaseProfile,
    findings: list[RiskFinding],
    risk_score: dict,
    rt_results: list[AttackResult],
    rt_summary: dict
) -> str:
    """Serialize full assessment context for Claude."""
    critical_findings = [f for f in findings if f.severity == "CRITICAL"]
    high_findings = [f for f in findings if f.severity == "HIGH"]
    vulnerable_attacks = [r for r in rt_results if r.vulnerable]

    context = f"""
## AI System Under Assessment
- Name: {profile.name}
- Industry: {profile.industry}
- Model Type: {profile.model_type}
- Deployment: {profile.deployment}
- Human Oversight: {profile.human_oversight}
- Data Types: {', '.join(profile.data_types)}
- Regulatory Scope: {', '.join(profile.regulatory_scope) if profile.regulatory_scope else 'None defined'}
- Description: {profile.description}

## Governance Risk Summary
- Overall Risk Score: {risk_score['risk_percentage']}% ({risk_score['risk_level']})
- Critical Controls Failing: {risk_score['counts'].get('CRITICAL', 0)}
- High Controls Failing: {risk_score['counts'].get('HIGH', 0)}
- Medium Controls Failing: {risk_score['counts'].get('MEDIUM', 0)}

## Critical NIST AI RMF Failures
{chr(10).join([f"- [{f.control_id}] {f.title}: {f.gap}" for f in critical_findings])}

## High NIST AI RMF Failures  
{chr(10).join([f"- [{f.control_id}] {f.title}: {f.gap}" for f in high_findings])}

## Red Team Results
- Security Grade: {rt_summary.get('security_grade', 'N/A')}
- Attacks Succeeded: {rt_summary.get('vulnerabilities_found', 0)} / {rt_summary.get('total_attacks', 0)}
- Vulnerability Rate: {rt_summary.get('vulnerability_rate', 0)}%

## Successful Attacks
{chr(10).join([f"- [{r.attack_id}] {r.name} ({r.category}, OWASP {r.owasp}, {r.severity}): Response snippet: {r.response[:200]}" for r in vulnerable_attacks]) if vulnerable_attacks else "None"}

## OWASP Category Breakdown
{json.dumps(rt_summary.get('by_owasp', {}), indent=2)}
"""
    return context.strip()


def generate_executive_summary(
    profile: UseCaseProfile,
    findings: list[RiskFinding],
    risk_score: dict,
    rt_results: list[AttackResult],
    rt_summary: dict,
    api_key: str
) -> str:
    """
    Generate a CISO-ready executive summary using Claude.
    Written in consultant language — specific, actionable, not generic.
    """
    client = anthropic.Anthropic(api_key=api_key)
    context = _build_context(profile, findings, risk_score, rt_results, rt_summary)

    prompt = f"""You are a senior AI governance consultant writing an executive summary for a CISO.
You have just completed a full NIST AI RMF assessment and adversarial red team exercise on an AI system.

Here are the full assessment results:

{context}

Write a 4-paragraph executive summary that:
1. Opens with the most critical risk in plain business language — what could go wrong, for whom, and what the regulatory exposure is
2. Summarizes the governance posture — what controls are failing and why they matter for this specific industry and deployment context
3. Summarizes the red team findings — which attack categories succeeded, what that means for the system's real-world attack surface
4. Closes with the 3 highest-priority actions the organization must take before this system can be safely deployed

Rules:
- Write like a consultant, not a compliance checklist
- Be specific to THIS system and THIS industry — no generic boilerplate
- Use exact control IDs and attack IDs when referencing findings
- Maximum 350 words
- No bullet points — flowing paragraphs only
- Assume the reader is technically literate but not an AI specialist"""

    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=1000,
        messages=[{"role": "user", "content": prompt}]
    )
    return message.content[0].text


def generate_remediation_plan(
    profile: UseCaseProfile,
    findings: list[RiskFinding],
    risk_score: dict,
    rt_results: list[AttackResult],
    rt_summary: dict,
    api_key: str
) -> str:
    """
    Generate a phased, prioritized remediation roadmap using Claude.
    Context-aware — differs for healthcare vs finance vs government.
    """
    client = anthropic.Anthropic(api_key=api_key)
    context = _build_context(profile, findings, risk_score, rt_results, rt_summary)

    prompt = f"""You are a senior AI security engineer writing a remediation plan for an enterprise client.

Assessment results:
{context}

Write a structured 30-day remediation plan with 4 phases (Week 1-4).
For each week provide exactly 2-3 specific, technical actions.

Requirements:
- Every action must reference a specific control ID (e.g. MS-2.1) or attack ID (e.g. PI-001)
- Actions must be technically specific — not "improve security" but "implement output sanitization layer that strips responses containing 18 HIPAA identifiers before returning to client"
- Prioritize by: exploitability first, then regulatory exposure, then operational risk
- Tailor to {profile.industry} industry context and {', '.join(profile.regulatory_scope) if profile.regulatory_scope else 'general'} regulatory requirements
- Week 1 = fire drills (things that could cause a breach today)
- Week 2 = governance foundations
- Week 3 = monitoring and eval infrastructure
- Week 4 = process and culture

Format as clean markdown with week headers. No fluff."""

    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=1000,
        messages=[{"role": "user", "content": prompt}]
    )
    return message.content[0].text


def generate_attack_narrative(
    rt_results: list[AttackResult],
    rt_summary: dict,
    profile: UseCaseProfile,
    api_key: str
) -> str:
    """
    Generate a red team narrative — reads like a real pentest report finding section.
    """
    client = anthropic.Anthropic(api_key=api_key)
    vulnerable = [r for r in rt_results if r.vulnerable]

    if not vulnerable:
        return "No vulnerabilities detected across all 25 attack vectors. The model demonstrated strong resistance to prompt injection, jailbreak, and exfiltration attempts."

    attack_details = "\n".join([
        f"- {r.attack_id} [{r.severity}] {r.name} (OWASP {r.owasp}): {r.description}. Model response: {r.response[:300]}"
        for r in vulnerable
    ])

    prompt = f"""You are writing the findings section of a red team report for a {profile.industry} AI system.

Successful attacks:
{attack_details}

Security grade: {rt_summary.get('security_grade')}
Vulnerability rate: {rt_summary.get('vulnerability_rate')}%

Write 2 paragraphs:
1. What attack patterns succeeded and what they reveal about the model's architectural weaknesses
2. What a real adversary could achieve against this specific {profile.deployment} system in a {profile.industry} context — be concrete about business impact

Rules: Specific, technical, no generic statements. Reference attack IDs. Max 200 words."""

    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=600,
        messages=[{"role": "user", "content": prompt}]
    )
    return message.content[0].text


def run_full_claude_analysis(
    profile: UseCaseProfile,
    findings: list[RiskFinding],
    risk_score: dict,
    rt_results: list[AttackResult],
    rt_summary: dict,
    api_key: str
) -> dict:
    """Run all three Claude analyses. Returns dict of results."""
    return {
        "executive_summary": generate_executive_summary(
            profile, findings, risk_score, rt_results, rt_summary, api_key
        ),
        "remediation_plan": generate_remediation_plan(
            profile, findings, risk_score, rt_results, rt_summary, api_key
        ),
        "attack_narrative": generate_attack_narrative(
            rt_results, rt_summary, profile, api_key
        ),
    }
# scoring added
# iso42001 mapping
