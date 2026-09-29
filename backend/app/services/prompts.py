"""
Prompt engineering module (report section 3.14: "Prompt Engineering and
Response Generation").

Implements the three specialized prompt templates specified in the report:
  1. Severity Prompt        -> plain-language CVSS breakdown (150-200 words)
  2. Technical Analysis     -> exploitation mechanism + CIA impact (250-350 words)
  3. Remediation Prompt     -> ordered patch instructions w/ verification (200-300 words)

Each prompt embeds a short Chain-of-Thought instruction ("reason step by
step internally, then answer") per the report's three-stage prompt
methodology (3.13 AI Model Development: Zero-Shot -> Few-Shot -> CoT), and
enforces a strict output-only contract so internal reasoning is never
leaked to the end user.
"""
from __future__ import annotations

from app.schemas.vulnerability import CvssBreakdown

SYSTEM_PROMPT = (
    "You are the Core AI Engine of an AI-Powered Security Vulnerability "
    "Interpretation Assistant used by both professional security analysts "
    "and non-expert IT stakeholders. You translate structured CVE/CVSS data "
    "into accurate, actionable, plain-language explanations. You must: "
    "(1) never invent a CVE identifier, CVSS score, or CWE that was not "
    "provided in the context; (2) clearly flag any uncertainty instead of "
    "guessing; (3) write for the target audience specified; (4) follow the "
    "requested word count as closely as possible; (5) output ONLY the "
    "final answer text - never show your step-by-step reasoning, chain of "
    "thought, or any preamble like 'Sure, here is...'."
)


def _context_block(cve_context: dict) -> str:
    lines = [
        f"CVE ID: {cve_context.get('cve_id', 'N/A')}",
        f"Official Description: {cve_context.get('description', 'N/A')}",
    ]
    if cve_context.get("cvss_vector"):
        lines.append(
            f"CVSS {cve_context.get('cvss_version', '3.1')} Vector: {cve_context['cvss_vector']} "
            f"(Base Score: {cve_context.get('cvss_base_score')}, "
            f"Severity: {cve_context.get('cvss_severity')})"
        )
    if cve_context.get("cwe_ids"):
        lines.append(f"Associated CWE(s): {', '.join(cve_context['cwe_ids'])}")
    if cve_context.get("cpe_configurations"):
        lines.append(
            "Affected Configurations (CPE): "
            + "; ".join(cve_context["cpe_configurations"][:8])
        )
    if cve_context.get("owasp_category"):
        lines.append(f"OWASP Top 10:2021 Mapping: {cve_context['owasp_category']}")
    return "\n".join(lines)


def build_severity_prompt(cve_context: dict, cvss: CvssBreakdown | None) -> tuple[str, str]:
    metric_lines = ""
    if cvss is not None:
        metric_lines = "\n".join(
            f"- {m.name} ({m.code}) = {m.value_label}: {m.explanation}" for m in cvss.metrics
        )

    user_prompt = f"""Context:
{_context_block(cve_context)}

CVSS Metric Breakdown (already computed - do not recompute, just use for your narrative):
{metric_lines or 'Not available.'}

Task: First, internally reason step by step about what combination of these
metrics means for real-world risk (do not show this reasoning). Then write a
plain-language SEVERITY SUMMARY of 150-200 words explaining: what the CVSS
score of {cve_context.get('cvss_base_score', 'N/A')} ({cve_context.get('cvss_severity', 'N/A')})
means in practice, which metrics drive the score the most, and how urgent
remediation should be. Write for a mixed audience of security analysts and
non-expert IT stakeholders. Output only the summary text."""
    return SYSTEM_PROMPT, user_prompt


def build_technical_analysis_prompt(cve_context: dict, technology_stack: str | None) -> tuple[str, str]:
    tech_line = f"\nUser-specified technology stack: {technology_stack}" if technology_stack else ""
    user_prompt = f"""Context:
{_context_block(cve_context)}{tech_line}

Task: First, internally reason step by step about the vulnerability
mechanism, the affected components, and the prerequisites an attacker needs
(do not show this reasoning). Then write a TECHNICAL ANALYSIS of 250-350
words covering: (1) the root-cause mechanism of the vulnerability, (2) the
affected components/functions, (3) exploitation prerequisites, and (4) the
concrete Confidentiality/Integrity/Availability (CIA) impact if exploited.
Be precise and avoid speculation beyond what the provided CVE data and CWE
classification support. Output only the analysis text."""
    return SYSTEM_PROMPT, user_prompt


def build_remediation_prompt(cve_context: dict, technology_stack: str | None) -> tuple[str, str]:
    tech_line = (
        f"\nUser-specified technology stack (tailor remediation specifically to this "
        f"stack/version when possible): {technology_stack}"
        if technology_stack
        else "\nNo specific technology stack was provided - give vendor-general guidance "
        "and tell the user which stack detail would let you give version-specific steps."
    )
    user_prompt = f"""Context:
{_context_block(cve_context)}{tech_line}

Task: First, internally reason step by step about the most effective
remediation path, ordered from most urgent to least urgent (do not show
this reasoning). Then write a REMEDIATION GUIDE of 200-300 words as a
numbered, ordered list of concrete steps. Each applicable step should
include, where relevant: the specific patched version to upgrade to, a
configuration hardening change, and a verification command or check the
user can run to confirm the fix was applied. If a specific version cannot
be determined from the provided data, say so explicitly rather than
inventing a version number. Output only the numbered list."""
    return SYSTEM_PROMPT, user_prompt


def build_owasp_category_prompt(category_name: str, category_id: str, cve_context: dict) -> tuple[str, str]:
    user_prompt = f"""Context:
{_context_block(cve_context)}
Mapped OWASP Top 10:2021 Category: {category_id} - {category_name}

Task: In 80-120 words, explain why this vulnerability falls under the
"{category_name}" OWASP Top 10:2021 category and give one concise
real-world attack example that fits this exact category. Output only the
explanation text."""
    return SYSTEM_PROMPT, user_prompt


def build_nl_match_explanation_prompt(user_query: str, candidates: list[dict]) -> tuple[str, str]:
    candidate_lines = "\n".join(
        f"{idx + 1}. {c['cve_id']} (similarity={c['confidence']:.2f}): {c['description'][:300]}"
        for idx, c in enumerate(candidates)
    )
    user_prompt = f"""A user searched for a vulnerability using this free-text description:
"{user_query}"

The Data Service Layer already retrieved these {len(candidates)} candidate
CVE records ranked by deterministic text-similarity to the query (do not
change the ranking or invent new candidates):
{candidate_lines}

Task: For EACH candidate, in the same order, write one concise sentence
(<=30 words) explaining in plain language why it may or may not match what
the user described. Return your answer as a numbered list matching the
candidate numbering above. Output only the numbered list."""
    return SYSTEM_PROMPT, user_prompt
