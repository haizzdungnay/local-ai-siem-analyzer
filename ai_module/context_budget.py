"""Shared context and usage checks for chat providers."""

import json


def positive_count(value) -> int | None:
    return value if type(value) is int and 0 < value < 2**63 else None


def plan_context(messages: list[dict], schema: dict, context_limit: int, requested_output: int) -> dict:
    # ponytail: use UTF-8 estimates until model-specific tokenization is available.
    contents = [message["content"] for message in messages]
    schema_text = json.dumps(schema, ensure_ascii=False, separators=(",", ":"))
    message_bytes = sum(len(content.encode("utf-8")) for content in contents)
    message_estimate = (message_bytes + 2) // 3
    estimate = message_estimate + (len(schema_text.encode("utf-8")) + 2) // 3 + 64
    return {
        "estimator": "utf8_bytes_div3_v1",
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
    # The UTF-8 estimate can overcount whitespace. This is advisory until calibrated.
    return (budget["status"] == "within_estimate" and observed is not None
            and observed * 2 < budget["estimated_message_count"])
