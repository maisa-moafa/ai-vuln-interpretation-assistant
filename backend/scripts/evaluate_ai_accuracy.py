#!/usr/bin/env python3
"""
AI accuracy evaluation harness (report section 3.16: "AI accuracy is
evaluated against ... reference interpretations using BLEU-4, ROUGE-L, and
BERTScore automated metrics, supplemented by human expert evaluation on a
5-point Likert scale across four dimensions: technical accuracy,
remediation practicality, completeness, and clarity.").

READ eval_reference_dataset.json's "_disclosure" field before treating any
number this script prints as "the AI accuracy evaluation required by
section 3.16." In short: the report specifies 50 expert-authored reference
interpretations; this repository ships 5 developer-written ones. What this
script gives you is the real, working mechanism (real BLEU-4 and ROUGE-L
implementations, a real comparison against real AI output, a real report
format, a real Likert-scale collection template) - not a substitute for
having qualified reviewers actually author 50 references and having real
human evaluators fill in the Likert form. Swap in a larger,
expert-authored eval_reference_dataset.json and this same script becomes
the genuine article.

Usage:
    # Uses the configured AI_PROVIDER/API key from the environment (.env)
    # and makes real LLM calls - this is the mode that produces a
    # meaningful accuracy number.
    python scripts/evaluate_ai_accuracy.py

    # Does not call any AI provider; runs the same deterministic canned
    # text the test suite mocks with. Useful only to smoke-test that the
    # scoring mechanism itself works (imports, JSON I/O, metric math) -
    # the resulting scores say nothing about real AI quality and the
    # script labels them accordingly.
    python scripts/evaluate_ai_accuracy.py --offline

    # Also emit a blank human-evaluation CSV template (report section
    # 3.16's 5-point Likert scale across 4 dimensions) for the same items,
    # for real evaluators to fill in by hand.
    python scripts/evaluate_ai_accuracy.py --likert-template

This script has NO required third-party dependencies beyond what
`requirements.txt` already installs for the app itself - BLEU-4 and
ROUGE-L are implemented directly below in pure Python (see
`bleu4_score`/`rouge_l_score`), specifically so this evaluation can run
without needing network access to install `nltk`/`rouge-score` in an
offline or restricted environment (the same constraint documented in the
project README section 7). If `nltk` and/or `rouge-score` ARE installed
(see requirements-dev.txt, which now lists them as optional
cross-validation deps), the script also runs their implementations
side-by-side and reports both, as a sanity check that the pure-Python
versions agree with the reference implementations. BERTScore is treated
the same way: attempted only if the `bert-score` package (and its model
download) is available, and clearly marked as skipped otherwise - it is
never required to run this script.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

os.environ.setdefault("JWT_SECRET_KEY", "eval-script-local-key-not-for-production")
os.environ.setdefault("NVD_SYNC_ENABLED", "false")


# ---------------------------------------------------------------------------
# Pure-Python BLEU-4 and ROUGE-L (no third-party dependency required)
# ---------------------------------------------------------------------------

def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def _ngrams(tokens: list[str], n: int) -> Counter:
    return Counter(tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1))


def bleu4_score(candidate: str, reference: str) -> float:
    """Single-reference BLEU-4 with the standard geometric mean of 1..4-gram
    modified precision and a brevity penalty (Papineni et al., 2002). This
    is the textbook formula NLTK's `sentence_bleu` implements; it is
    reimplemented here directly so this script has no required dependency
    on `nltk`."""
    cand_tokens = _tokenize(candidate)
    ref_tokens = _tokenize(reference)
    if not cand_tokens or not ref_tokens:
        return 0.0

    precisions = []
    for n in range(1, 5):
        cand_ngrams = _ngrams(cand_tokens, n)
        ref_ngrams = _ngrams(ref_tokens, n)
        if not cand_ngrams:
            precisions.append(0.0)
            continue
        overlap = sum(min(count, ref_ngrams.get(gram, 0)) for gram, count in cand_ngrams.items())
        total = sum(cand_ngrams.values())
        precisions.append(overlap / total if total else 0.0)

    if any(p == 0.0 for p in precisions):
        # Standard practice: BLEU-4 is 0 if any n-gram precision is 0
        # (avoids -inf in the log-based geometric mean). Some
        # implementations apply smoothing instead; we report the
        # unsmoothed score and note this in the printed report so the
        # number is not mistaken for a smoothed BLEU variant.
        geo_mean = 0.0
    else:
        geo_mean = math.exp(sum(math.log(p) for p in precisions) / 4)

    cand_len, ref_len = len(cand_tokens), len(ref_tokens)
    brevity_penalty = 1.0 if cand_len > ref_len else math.exp(1 - ref_len / cand_len) if cand_len > 0 else 0.0
    return geo_mean * brevity_penalty


def _lcs_length(a: list[str], b: list[str]) -> int:
    if not a or not b:
        return 0
    prev = [0] * (len(b) + 1)
    for token_a in a:
        curr = [0] * (len(b) + 1)
        for j, token_b in enumerate(b, start=1):
            curr[j] = prev[j - 1] + 1 if token_a == token_b else max(prev[j], curr[j - 1])
        prev = curr
    return prev[-1]


def rouge_l_score(candidate: str, reference: str) -> dict[str, float]:
    """ROUGE-L (Lin, 2004): precision/recall/F1 based on the longest common
    subsequence between candidate and reference token sequences.
    Reimplemented directly here for the same no-required-dependency reason
    as bleu4_score above."""
    cand_tokens = _tokenize(candidate)
    ref_tokens = _tokenize(reference)
    if not cand_tokens or not ref_tokens:
        return {"precision": 0.0, "recall": 0.0, "f1": 0.0}

    lcs = _lcs_length(cand_tokens, ref_tokens)
    precision = lcs / len(cand_tokens)
    recall = lcs / len(ref_tokens)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {"precision": precision, "recall": recall, "f1": f1}


# ---------------------------------------------------------------------------
# Optional cross-validation against nltk / rouge-score, if installed
# ---------------------------------------------------------------------------

def _cross_check_bleu(candidate: str, reference: str) -> float | None:
    try:
        from nltk.translate.bleu_score import SmoothingFunction, sentence_bleu
    except ImportError:
        return None
    return sentence_bleu(
        [_tokenize(reference)], _tokenize(candidate), smoothing_function=SmoothingFunction().method1
    )


def _cross_check_rouge_l(candidate: str, reference: str) -> float | None:
    try:
        from rouge_score import rouge_scorer
    except ImportError:
        return None
    scorer = rouge_scorer.RougeScorer(["rougeL"], use_stemmer=True)
    return scorer.score(reference, candidate)["rougeL"].fmeasure


def _try_bertscore(candidates: list[str], references: list[str]) -> list[float] | None:
    try:
        from bert_score import score as bert_score_fn
    except ImportError:
        print(
            "  (BERTScore skipped: `bert-score` is not installed. It is optional - see "
            "requirements-dev.txt - and downloads a transformer model on first use, so it "
            "is never required to run this script.)"
        )
        return None
    try:
        _p, _r, f1 = bert_score_fn(candidates, references, lang="en", verbose=False)
        return [float(x) for x in f1]
    except Exception as exc:  # noqa: BLE001
        print(f"  (BERTScore skipped: failed to run - {exc})")
        return None


# ---------------------------------------------------------------------------
# Generating AI completions for each reference-set entry
# ---------------------------------------------------------------------------

SECTIONS = ("severity_summary", "technical_analysis", "remediation_guide")


def _cve_context_for(cve_id: str) -> dict:
    from app.services.nvd_client import normalize_cve_record
    from tests.fixture_cves import get_by_id

    raw = get_by_id(cve_id)
    if raw is None:
        raise SystemExit(f"'{cve_id}' (from eval_reference_dataset.json) is not in tests/fixture_cves.py")
    return normalize_cve_record(raw)


def _offline_stub_text(section: str) -> str:
    stubs = {
        "severity_summary": "This is deterministic offline-stub text standing in for a severity summary; "
        "it is not a real AI response and will score poorly against any real reference on purpose.",
        "technical_analysis": "This is deterministic offline-stub text standing in for a technical analysis; "
        "it is not a real AI response and will score poorly against any real reference on purpose.",
        "remediation_guide": "1. This is deterministic offline-stub text standing in for a remediation guide.\n"
        "2. It is not a real AI response.",
    }
    return stubs[section]


async def _generate_completion(section: str, cve_context: dict, offline: bool) -> str:
    if offline:
        return _offline_stub_text(section)

    from app.services import prompts
    from app.services.ai_engine import AIEngine, AIEngineError
    from app.services.cvss import build_cvss_breakdown

    cvss_breakdown = None
    if cve_context.get("cvss_vector"):
        cvss_breakdown = build_cvss_breakdown(
            cve_context["cvss_vector"], precomputed_score=cve_context.get("cvss_base_score")
        )

    builders = {
        "severity_summary": lambda: prompts.build_severity_prompt(cve_context, cvss_breakdown),
        "technical_analysis": lambda: prompts.build_technical_analysis_prompt(cve_context, None),
        "remediation_guide": lambda: prompts.build_remediation_prompt(cve_context, None),
    }
    system_prompt, user_prompt = builders[section]()

    engine = AIEngine()
    try:
        completion = await engine.complete(system_prompt, user_prompt, max_tokens=700)
    except AIEngineError as exc:
        raise SystemExit(
            f"AI call failed ({exc}). Set AI_PROVIDER + the matching API key in your environment/.env "
            f"(a free Gemini or Groq key both work - see README section 3), or pass --offline to smoke-test "
            f"the scoring mechanism without calling any AI provider."
        )
    return completion.text


# ---------------------------------------------------------------------------
# Main evaluation run
# ---------------------------------------------------------------------------

async def run_evaluation(dataset_path: Path, offline: bool) -> dict:
    dataset = json.loads(dataset_path.read_text())
    entries = dataset["entries"]

    print("=" * 78)
    print("AI ACCURACY EVALUATION (report section 3.16)")
    print("=" * 78)
    print(dataset.get("_disclosure", ""))
    print()
    if offline:
        print(
            "*** --offline mode: no AI provider was called. Every score below compares a "
            "fixed stub string against the reference text and is meaningless as an accuracy "
            "measurement - it only proves the BLEU-4/ROUGE-L scoring code runs. ***"
        )
        print()

    per_entry_results = []
    all_candidates: list[str] = []
    all_references: list[str] = []

    for entry in entries:
        cve_id = entry["cve_id"]
        cve_context = _cve_context_for(cve_id)
        print(f"--- {cve_id} ---")
        section_scores = {}
        for section in SECTIONS:
            reference_text = entry[section]
            candidate_text = await _generate_completion(section, cve_context, offline)

            bleu = bleu4_score(candidate_text, reference_text)
            rouge = rouge_l_score(candidate_text, reference_text)

            nltk_bleu = _cross_check_bleu(candidate_text, reference_text)
            rouge_score_lib = _cross_check_rouge_l(candidate_text, reference_text)

            section_scores[section] = {
                "bleu4": round(bleu, 4),
                "rouge_l_f1": round(rouge["f1"], 4),
                "rouge_l_precision": round(rouge["precision"], 4),
                "rouge_l_recall": round(rouge["recall"], 4),
                "nltk_bleu4_cross_check": round(nltk_bleu, 4) if nltk_bleu is not None else None,
                "rouge_score_lib_cross_check": round(rouge_score_lib, 4) if rouge_score_lib is not None else None,
                "candidate_word_count": len(candidate_text.split()),
                "reference_word_count": len(reference_text.split()),
            }
            all_candidates.append(candidate_text)
            all_references.append(reference_text)

            print(
                f"  {section:20s} BLEU-4={bleu:.3f}  ROUGE-L(F1)={rouge['f1']:.3f}"
                + (f"  [nltk BLEU-4={nltk_bleu:.3f}]" if nltk_bleu is not None else "")
            )
        per_entry_results.append({"cve_id": cve_id, "sections": section_scores})

    print()
    print("BERTScore (optional; skipped automatically if `bert-score` is not installed):")
    bertscores = _try_bertscore(all_candidates, all_references)
    if bertscores is not None:
        mean_bertscore = sum(bertscores) / len(bertscores)
        print(f"  Mean BERTScore F1 across all sections/entries: {mean_bertscore:.4f}")
    else:
        mean_bertscore = None

    mean_bleu = sum(s["bleu4"] for r in per_entry_results for s in r["sections"].values()) / (
        len(per_entry_results) * len(SECTIONS)
    )
    mean_rouge = sum(s["rouge_l_f1"] for r in per_entry_results for s in r["sections"].values()) / (
        len(per_entry_results) * len(SECTIONS)
    )

    print()
    print("=" * 78)
    print(f"Mean BLEU-4:    {mean_bleu:.4f}")
    print(f"Mean ROUGE-L F1: {mean_rouge:.4f}")
    if mean_bertscore is not None:
        print(f"Mean BERTScore F1: {mean_bertscore:.4f}")
    print("=" * 78)
    print(
        "Reminder: these means are computed over "
        f"{len(entries)} reference entries, not the report's specified 50 "
        "expert-authored references. See the disclosure printed above."
    )

    return {
        "offline_stub_mode": offline,
        "dataset_entry_count": len(entries),
        "per_entry_results": per_entry_results,
        "mean_bleu4": round(mean_bleu, 4),
        "mean_rouge_l_f1": round(mean_rouge, 4),
        "mean_bertscore_f1": round(mean_bertscore, 4) if mean_bertscore is not None else None,
    }


def write_likert_template(dataset_path: Path, output_path: Path) -> None:
    """Emits a blank CSV for the human-evaluation half of section 3.16:
    "human expert evaluation on a 5-point Likert scale across four
    dimensions: technical accuracy, remediation practicality,
    completeness, and clarity." This script cannot fill this in - only a
    real human evaluator can - so every score column is left blank on
    purpose."""
    import csv

    dataset = json.loads(dataset_path.read_text())
    dimensions = ["technical_accuracy", "remediation_practicality", "completeness", "clarity"]

    with output_path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["cve_id", "evaluator_name", *[f"{d}_1to5" for d in dimensions], "comments"]
        )
        for entry in dataset["entries"]:
            writer.writerow([entry["cve_id"], "", "", "", "", "", ""])

    print(f"Wrote a blank Likert-scale evaluation template to {output_path}")
    print(
        "Every score cell is intentionally blank - hand this file to a real evaluator "
        "(ideally someone with security expertise, per the report's methodology) to fill in "
        "by hand against the AI's actual generated report for each CVE."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path(__file__).with_name("eval_reference_dataset.json"),
        help="Path to the reference dataset JSON (default: eval_reference_dataset.json next to this script).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip real AI calls; smoke-test the scoring mechanism with deterministic stub text only.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the full JSON results to, in addition to the console report.",
    )
    parser.add_argument(
        "--likert-template",
        action="store_true",
        help="Also write a blank human-evaluation Likert-scale CSV template (see report section 3.16).",
    )
    args = parser.parse_args()

    results = asyncio.run(run_evaluation(args.dataset, args.offline))

    if args.output:
        args.output.write_text(json.dumps(results, indent=2))
        print(f"\nFull results written to {args.output}")

    if args.likert_template:
        write_likert_template(args.dataset, Path(__file__).with_name("likert_evaluation_template.csv"))


if __name__ == "__main__":
    main()
