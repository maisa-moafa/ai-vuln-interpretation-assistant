"""
Prompt engineering module (report section 3.14: "Prompt Engineering and
Response Generation").

Implements the three specialized prompt templates specified in the report:
  1. Severity Prompt        -> plain-language CVSS breakdown (150-200 words)
  2. Technical Analysis     -> exploitation mechanism + CIA impact (250-350 words)
  3. Remediation Prompt     -> ordered patch instructions w/ verification (200-300 words)

Section 3.13 ("AI Model Development") describes three successive prompt
DEVELOPMENT stages used to arrive at the final production prompt: (1)
Zero-Shot baseline, (2) Few-Shot (three curated exemplars embedded in the
system prompt), (3) Chain-of-Thought (step-by-step internal reasoning added
on top of the few-shot exemplars). `AI_PROMPT_STRATEGY` (see
app/core/config.py) makes this a genuine, runtime-selectable code path
rather than only a docstring claim, so the three stages can actually be
run and compared against each other for the report's evaluation section
(3.16) - not just described. "cot" (the final, most-developed stage) is
the production default.
"""
from __future__ import annotations

from app.core.config import get_settings
from app.schemas.vulnerability import CvssBreakdown

SYSTEM_PROMPT_BASE = (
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

# Stage 2 (Few-Shot): three curated exemplars, one per output style, embedded
# directly in the system prompt. Kept deliberately short (not full 150-350
# word replicas) to bound the extra token/cost overhead added to every
# request - a genuine engineering trade-off worth disclosing rather than
# hiding: a longer, more numerous exemplar set would likely improve
# consistency further but was judged not worth the added latency/cost for a
# free-tier-hosted demo system.
FEW_SHOT_EXAMPLES = """Three worked examples of the expected style, drawn from real, well-known CVEs (few-shot exemplars):

Example 1 (Severity Summary style) - CVE-2019-0708 "BlueKeep" (Critical, 9.8):
"A CVSS score of 9.8 (Critical) means this flaw is about as dangerous as they get: a remote, \
unauthenticated attacker can trigger it over the network with no user interaction at all. The \
score is driven almost entirely by Attack Vector=Network and Privileges Required=None - there is \
no meaningful barrier between an attacker on the internet and full code execution on the target. \
Remediation should be treated as an emergency, not a routine patch cycle."

Example 2 (Technical Analysis style) - CVE-2014-0160 "Heartbleed" (High, 7.5):
"The vulnerability originates in OpenSSL's TLS heartbeat extension, which echoes back a \
client-supplied payload length without validating it against the payload actually sent. An \
attacker sends a heartbeat request claiming a large payload length but only a tiny payload; the \
server echoes back up to 64KB of adjacent process memory, which can include private keys, session \
tokens, and passwords. No authentication is required, and the flaw is remotely exploitable against \
any unpatched server exposing TLS."

Example 3 (Remediation Guide style) - CVE-2017-5638 "Apache Struts2 OGNL" (Critical, 9.8):
"1. Upgrade Apache Struts to 2.3.32 or 2.5.10.1 or later, which validate the Content-Type header \
before OGNL evaluation. 2. If upgrading immediately is not possible, add a filter that rejects \
requests with a malformed multipart Content-Type header. 3. Verify the fix by confirming the \
patched Struts version with `unzip -p struts2-core-*.jar META-INF/MANIFEST.MF | grep \
Implementation-Version` and re-running the original proof-of-concept request to confirm it no \
longer executes."
"""

# Stage 3 (Chain-of-Thought): appended on top of the few-shot exemplars.
COT_INSTRUCTION = (
    "Before writing your final answer, first reason step by step, internally "
    "and silently, about what the evidence actually supports. Never reveal "
    "this internal reasoning in your output - only the final answer text "
    "described in the task below."
)


def _system_prompt() -> str:
    """Builds the system prompt for the currently-configured prompt
    development stage (AI_PROMPT_STRATEGY: zero_shot | few_shot | cot)."""
    strategy = get_settings().AI_PROMPT_STRATEGY
    parts = [SYSTEM_PROMPT_BASE]
    if strategy in ("few_shot", "cot"):
        parts.append(FEW_SHOT_EXAMPLES)
    if strategy == "cot":
        parts.append(COT_INSTRUCTION)
    return "\n\n".join(parts)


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

Task: Write a plain-language SEVERITY SUMMARY of 150-200 words explaining: what
the CVSS score of {cve_context.get('cvss_base_score', 'N/A')} ({cve_context.get('cvss_severity', 'N/A')})
means in practice, which metrics drive the score the most, and how urgent
remediation should be. Write for a mixed audience of security analysts and
non-expert IT stakeholders. Output only the summary text."""
    return _system_prompt(), user_prompt


def build_technical_analysis_prompt(cve_context: dict, technology_stack: str | None) -> tuple[str, str]:
    tech_line = f"\nUser-specified technology stack: {technology_stack}" if technology_stack else ""
    user_prompt = f"""Context:
{_context_block(cve_context)}{tech_line}

Task: Write a TECHNICAL ANALYSIS of 250-350
words covering: (1) the root-cause mechanism of the vulnerability, (2) the
affected components/functions, (3) exploitation prerequisites, and (4) the
concrete Confidentiality/Integrity/Availability (CIA) impact if exploited.
Be precise and avoid speculation beyond what the provided CVE data and CWE
classification support. Output only the analysis text."""
    return _system_prompt(), user_prompt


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

Task: Write a REMEDIATION GUIDE of 200-300 words as a
numbered, ordered list of concrete steps, ordered from most urgent to least
urgent. Each applicable step should include, where relevant: the specific
patched version to upgrade to, a configuration hardening change, and a
verification command or check the user can run to confirm the fix was
applied. If a specific version cannot be determined from the provided data,
say so explicitly rather than inventing a version number. Output only the
numbered list."""
    return _system_prompt(), user_prompt


def build_owasp_category_prompt(category_name: str, category_id: str, cve_context: dict) -> tuple[str, str]:
    """OWASP explanation derived from a specific CVE's CWE mapping (Table 8,
    input type 1, the 'CVE ID' pipeline's automatic OWASP-mapping step)."""
    user_prompt = f"""Context:
{_context_block(cve_context)}
Mapped OWASP Top 10:2021 Category: {category_id} - {category_name}

Task: In 80-120 words, explain why this vulnerability falls under the
"{category_name}" OWASP Top 10:2021 category and give one concise
real-world attack example that fits this exact category. Output only the
explanation text."""
    return _system_prompt(), user_prompt


def build_owasp_category_standalone_prompt(category_name: str, category_id: str) -> tuple[str, str]:
    """OWASP explanation for a category selected directly by the user, with
    no specific CVE involved (Table 8, input type 5: 'OWASP Category ->
    OWASP Mapper + LLM -> Category Analysis: Category explanation with
    real-world attack examples')."""
    user_prompt = f"""A user selected the OWASP Top 10:2021 category "{category_id} - {category_name}"
directly from a category list (no specific CVE is involved in this request).

Task: In 120-180 words, explain in plain language: (1) what kind of
weakness this category covers in general, (2) why it is common and
dangerous in real web applications, and (3) one concrete, well-known
real-world attack example that fits this exact category (name a real,
publicly documented incident or vulnerability class if one is well known;
otherwise construct a realistic representative scenario and say so).
Output only the explanation text."""
    return _system_prompt(), user_prompt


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
    return _system_prompt(), user_prompt
