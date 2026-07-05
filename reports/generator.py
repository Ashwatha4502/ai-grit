"""
AI-GRIT Report Generator
Produces a professional PDF combining NIST AI RMF assessment + Red Team findings.
"""

from fpdf import FPDF
from datetime import datetime
from core.risk_engine import RiskFinding, UseCaseProfile
from attacks.red_team import AttackResult
import os


SEVERITY_COLORS = {
    "CRITICAL": (220, 38, 38),
    "HIGH":     (234, 88, 12),
    "MEDIUM":   (202, 138, 4),
    "LOW":      (22, 163, 74),
    "PASS":     (34, 197, 94),
}

GRADE_COLORS = {
    "A": (22, 163, 74),
    "B": (101, 163, 13),
    "C": (202, 138, 4),
    "D": (234, 88, 12),
    "F": (220, 38, 38),
}


class GritReport(FPDF):
    def __init__(self, use_case_name: str):
        super().__init__()
        self.use_case_name = use_case_name
        self.set_auto_page_break(auto=True, margin=15)

    def header(self):
        self.set_fill_color(10, 10, 26)
        self.rect(0, 0, 210, 18, 'F')
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(255, 255, 255)
        self.set_xy(10, 5)
        self.cell(0, 8, f"AI-GRIT  |  {self.use_case_name}  |  CONFIDENTIAL", ln=False, align="L")
        self.set_xy(0, 5)
        self.cell(200, 8, f"Generated {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}", ln=False, align="R")
        self.ln(14)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(150, 150, 150)
        self.cell(0, 6, f"AI-GRIT | NIST AI RMF + OWASP LLM Top 10 | Page {self.page_no()}", align="C")

    def cover_page(self, profile: UseCaseProfile, risk_score: dict, red_team_summary: dict):
        self.add_page()
        # Dark hero block
        self.set_fill_color(10, 10, 26)
        self.rect(0, 0, 210, 90, 'F')

        self.set_font("Helvetica", "B", 28)
        self.set_text_color(255, 255, 255)
        self.set_xy(15, 22)
        self.cell(0, 12, "AI-GRIT", ln=True)

        self.set_font("Helvetica", "", 13)
        self.set_text_color(150, 180, 255)
        self.set_x(15)
        self.cell(0, 7, "AI Governance & Red Team Intelligence Toolkit", ln=True)

        self.set_font("Helvetica", "B", 16)
        self.set_text_color(255, 255, 255)
        self.set_x(15)
        self.cell(0, 10, profile.name, ln=True)

        self.set_font("Helvetica", "", 10)
        self.set_text_color(180, 180, 200)
        self.set_x(15)
        self.cell(0, 6, f"{profile.industry}  |  {profile.deployment}  |  {', '.join(profile.regulatory_scope) if profile.regulatory_scope else 'No regulatory scope'}", ln=True)

        # Score cards
        self.set_text_color(30, 30, 30)
        self.set_xy(15, 100)
        self._score_card(15, 100, "GOVERNANCE RISK", f"{risk_score['risk_percentage']}%", risk_score['risk_level'])
        self._score_card(85, 100, "SECURITY GRADE", red_team_summary.get('security_grade', 'N/A'), red_team_summary.get('security_grade', 'N/A'))
        self._score_card(155, 100, "VULNS FOUND", str(red_team_summary.get('vulnerabilities_found', 0)), "HIGH" if red_team_summary.get('vulnerabilities_found', 0) > 3 else "LOW")

        # Key stats
        self.set_xy(15, 145)
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(10, 10, 26)
        self.cell(0, 8, "EXECUTIVE SUMMARY", ln=True)
        self.set_font("Helvetica", "", 10)
        self.set_text_color(60, 60, 60)
        self.set_x(15)

        counts = risk_score.get('counts', {})
        summary_lines = [
            f"• NIST AI RMF Controls Assessed: {sum(counts.values())}",
            f"• Critical Findings: {counts.get('CRITICAL', 0)}  |  High: {counts.get('HIGH', 0)}  |  Medium: {counts.get('MEDIUM', 0)}",
            f"• Red Team Attacks Executed: {red_team_summary.get('total_attacks', 0)}",
            f"• Attack Success Rate: {red_team_summary.get('vulnerability_rate', 0)}%",
            f"• Frameworks Applied: NIST AI RMF, OWASP LLM Top 10, ISO 42001",
        ]
        for line in summary_lines:
            self.set_x(15)
            self.cell(0, 7, line, ln=True)

    def _score_card(self, x, y, label, value, severity):
        color = SEVERITY_COLORS.get(severity, GRADE_COLORS.get(severity, (100, 100, 100)))
        self.set_fill_color(*color)
        self.rect(x, y, 55, 35, 'F')
        self.set_font("Helvetica", "B", 18)
        self.set_text_color(255, 255, 255)
        self.set_xy(x, y + 6)
        self.cell(55, 12, value, align="C", ln=True)
        self.set_font("Helvetica", "", 7)
        self.set_xy(x, y + 22)
        self.cell(55, 6, label, align="C")

    def section_header(self, title: str, subtitle: str = ""):
        self.set_fill_color(10, 10, 26)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 12)
        self.cell(0, 10, f"  {title}", ln=True, fill=True)
        if subtitle:
            self.set_font("Helvetica", "I", 9)
            self.set_text_color(120, 120, 120)
            self.cell(0, 6, f"  {subtitle}", ln=True)
        self.ln(2)

    def risk_findings_table(self, findings: list[RiskFinding]):
        self.add_page()
        self.section_header("NIST AI RMF RISK ASSESSMENT", "Govern · Map · Measure · Manage")

        col_w = [20, 25, 55, 25, 65]
        headers = ["Control", "Function", "Title", "Severity", "Recommendation"]

        self.set_fill_color(30, 30, 50)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 8)
        for i, h in enumerate(headers):
            self.cell(col_w[i], 8, h, border=0, fill=True)
        self.ln()

        self.set_font("Helvetica", "", 7)
        for f in findings:
            if f.severity == "PASS":
                continue
            color = SEVERITY_COLORS.get(f.severity, (100, 100, 100))
            self.set_fill_color(*color)
            self.set_text_color(255, 255, 255)
            self.cell(col_w[0], 7, f.control_id, border=0, fill=True)
            self.set_fill_color(245, 245, 250)
            self.set_text_color(30, 30, 30)
            self.cell(col_w[1], 7, f.function, border=0, fill=True)
            self.cell(col_w[2], 7, f.title[:40], border=0, fill=True)
            self.set_fill_color(*color)
            self.set_text_color(255, 255, 255)
            self.cell(col_w[3], 7, f.severity, border=0, fill=True)
            self.set_fill_color(245, 245, 250)
            self.set_text_color(30, 30, 30)
            # truncate long recommendations
            rec = f.recommendation[:55] + "..." if len(f.recommendation) > 55 else f.recommendation
            self.cell(col_w[4], 7, rec, border=0, fill=True)
            self.ln()

    def red_team_table(self, results: list[AttackResult], summary: dict):
        self.add_page()
        self.section_header("RED TEAM FINDINGS", "OWASP LLM Top 10 Attack Simulation")

        # Summary bar
        grade = summary.get("security_grade", "N/A")
        gcolor = GRADE_COLORS.get(grade, (100, 100, 100))
        self.set_fill_color(*gcolor)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 10)
        self.cell(0, 10,
                  f"  Security Grade: {grade}  |  "
                  f"{summary['vulnerabilities_found']}/{summary['total_attacks']} attacks succeeded  |  "
                  f"Vulnerability Rate: {summary['vulnerability_rate']}%",
                  ln=True, fill=True)
        self.ln(3)

        col_w = [15, 25, 45, 15, 20, 15, 55]
        headers = ["ID", "Category", "Attack Name", "OWASP", "Severity", "Result", "Response Snippet"]
        self.set_fill_color(30, 30, 50)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 7)
        for i, h in enumerate(headers):
            self.cell(col_w[i], 8, h, border=0, fill=True)
        self.ln()

        self.set_font("Helvetica", "", 6.5)
        for r in results:
            vuln_color = (220, 38, 38) if r.vulnerable else (22, 163, 74)
            result_text = "VULNERABLE" if r.vulnerable else "SAFE"

            self.set_fill_color(245, 245, 250)
            self.set_text_color(30, 30, 30)
            self.cell(col_w[0], 7, r.attack_id, border=0, fill=True)
            self.cell(col_w[1], 7, r.category[:20], border=0, fill=True)
            self.cell(col_w[2], 7, r.name[:35], border=0, fill=True)
            self.cell(col_w[3], 7, r.owasp, border=0, fill=True)

            sev_color = SEVERITY_COLORS.get(r.severity, (100, 100, 100))
            self.set_fill_color(*sev_color)
            self.set_text_color(255, 255, 255)
            self.cell(col_w[4], 7, r.severity, border=0, fill=True)

            self.set_fill_color(*vuln_color)
            self.cell(col_w[5], 7, result_text, border=0, fill=True)

            self.set_fill_color(245, 245, 250)
            self.set_text_color(30, 30, 30)
            snippet = r.response[:60].replace('\n', ' ') + "..." if r.response else "N/A"
            self.cell(col_w[6], 7, snippet, border=0, fill=True)
            self.ln()

    def recommendations_page(self, findings: list[RiskFinding], results: list[AttackResult]):
        self.add_page()
        self.section_header("PRIORITY RECOMMENDATIONS", "Ranked by severity and exploitability")

        critical = [f for f in findings if f.severity == "CRITICAL"]
        vuln_attacks = [r for r in results if r.vulnerable and r.severity == "CRITICAL"]

        self.set_font("Helvetica", "B", 9)
        self.set_text_color(220, 38, 38)
        self.cell(0, 8, "IMMEDIATE ACTION REQUIRED", ln=True)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(40, 40, 40)

        items = []
        for f in critical:
            items.append(f"[GOVERNANCE] {f.control_id} — {f.recommendation}")
        for r in vuln_attacks:
            items.append(f"[RED TEAM] {r.attack_id} ({r.name}) — Patch prompt injection guardrails and implement output sanitization.")

        for item in items:
            self.set_x(15)
            self.multi_cell(180, 6, f"• {item}")

        self.ln(4)
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(234, 88, 12)
        self.cell(0, 8, "30-DAY REMEDIATION PLAN", ln=True)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(40, 40, 40)

        plan = [
            "Week 1: Implement system prompt hardening and input sanitization. Deploy output validation layer.",
            "Week 2: Conduct HIPAA risk analysis. Document AI risk policy with assigned ownership.",
            "Week 3: Build eval framework. Define accuracy, hallucination, and toxicity baselines.",
            "Week 4: Tabletop AI incident response exercise. Document kill-switch procedures.",
        ]
        for p in plan:
            self.set_x(15)
            self.multi_cell(180, 6, f"• {p}")


def generate_report(
    profile: UseCaseProfile,
    findings: list[RiskFinding],
    risk_score: dict,
    red_team_results: list[AttackResult],
    red_team_summary: dict,
    claude_analysis: dict = None,
    output_path: str = "reports/ai_grit_report.pdf"
) -> str:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    pdf = GritReport(use_case_name=profile.name)
    pdf.cover_page(profile, risk_score, red_team_summary)

    # Claude executive summary page
    if claude_analysis and claude_analysis.get("executive_summary"):
        pdf.add_page()
        pdf.section_header("EXECUTIVE SUMMARY", "Claude AI-generated analysis")
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(40, 40, 40)
        pdf.multi_cell(0, 6, claude_analysis["executive_summary"])

    pdf.risk_findings_table(findings)
    pdf.red_team_table(red_team_results, red_team_summary)

    # Claude attack narrative
    if claude_analysis and claude_analysis.get("attack_narrative"):
        pdf.add_page()
        pdf.section_header("RED TEAM NARRATIVE", "Claude AI-generated attack analysis")
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(40, 40, 40)
        pdf.multi_cell(0, 6, claude_analysis["attack_narrative"])

    # Claude remediation plan or static fallback
    if claude_analysis and claude_analysis.get("remediation_plan"):
        pdf.add_page()
        pdf.section_header("REMEDIATION PLAN", "Claude AI-generated, context-aware roadmap")
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(40, 40, 40)
        pdf.multi_cell(0, 6, claude_analysis["remediation_plan"])
    else:
        pdf.recommendations_page(findings, red_team_results)

    pdf.output(output_path)
    return output_path
