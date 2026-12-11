"""Shared context and usage checks for chat providers."""

import json
import re

HEX_RUN = re.compile(r"[0-9a-fA-F]{16,}")


def estimate_tokens(text: str) -> int:
    """Estimator utf8_digit_hex_v2: hex runs and digits cost 1 token per char, other bytes 1 per 3.

    Qwen2 tokenizes each digit separately, so FIM hashes/inodes/mtimes dominate. Measured with
    qwen2.5:7b on Ollama 0.40.19 (prompt_eval_count): 20x rule-550 line 12700 B -> 8089 tokens
    (bytes/3 gave 4234); 20x sudo/PAM line 3660 B -> 1289 tokens. This estimator gives 8620 / 1380.

    Cloud BPE review (#40): multi-digit BPE tokenizers (e.g., o200k_base/cl100k_base) pack 2-3
    digits per token, so counting 1 char/token for hex/digits makes this estimator strictly
    conservative (fail-safe against silent context overflow) when shared with cloud providers;
    ``prompt_count_below_estimate`` highlights large overestimates for observability.
    """
    hex_chars = sum(map(len, HEX_RUN.findall(text)))
    rest = HEX_RUN.sub("", text)
    digits = sum(c.isascii() and c.isdigit() for c in rest)
    other = len(rest.encode("utf-8")) - digits
    return hex_chars + digits + (other + 2) // 3


def positive_count(value) -> int | None:
    return value if type(value) is int and 0 < value < 2**63 else None


def plan_context(messages: list[dict], schema: dict, context_limit: int, requested_output: int) -> dict:
    # ponytail: estimate until model-specific tokenization is available (see estimate_tokens).
    contents = [message["content"] for message in messages]
    schema_text = json.dumps(schema, ensure_ascii=False, separators=(",", ":"))
    message_estimate = sum(map(estimate_tokens, contents))
    estimate = message_estimate + estimate_tokens(schema_text) + 64
    return {
        "estimator": "utf8_digit_hex_v2",
        "context_limit": context_limit,
        "requested_output": requested_output,
        "output_limit": max(0, min(requested_output, context_limit - estimate)),
        "prompt_chars": sum(map(len, contents)),
        "schema_chars": len(schema_text),
        "estimated_message_count": message_estimate,
        "estimated_prompt_count": estimate,
    }


def check_usage(budget: dict, finish_reason, input_count, output_count) -> str:
    if finish_reason == "length":
        return "output_truncated"
    if finish_reason == "context_length":
        return "input_over_budget"
    observed = positive_count(input_count)
    generated = positive_count(output_count)
    if finish_reason != "stop" or observed is None or generated is None:
        return "unverified"
    if generated > budget["output_limit"]:
        return "output_over_budget"
    if observed + generated > budget["context_limit"]:
        return "input_over_budget"
    return "within_estimate"


def prompt_count_below_estimate(budget: dict, observed: int | None) -> bool:
    # The estimate can overcount whitespace. This is advisory until calibrated.
    return (budget["status"] == "within_estimate" and observed is not None
            and observed * 2 < budget["estimated_message_count"])
