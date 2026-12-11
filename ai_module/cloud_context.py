"""Opt-in OpenAI-compatible context contract for sanitized inputs."""

from time import perf_counter

from context_budget import check_usage, plan_context, positive_count, prompt_count_below_estimate
from llm import MIN_WINDOW_OUTPUT_COUNT, WINDOW_OUTPUT_SCHEMA, _parse_window_payload


def analyze_cloud_window(system_prompt: str, sanitized_context: str, *, model: str, max_context_tokens: int,
                         max_output_tokens: int, transport, enabled=False, language="en", schema=None,
                         parse_output=None):
    """Use an explicit transport yielding OpenAI-compatible event dictionaries.

    Shares ``utf8_digit_hex_v2`` for pre-flight sizing: conservative on hex/digit-heavy SIEM logs
    and plain English prose (flagged via ``prompt_count_below_estimate``), while relying on
    ``check_usage()`` over observed ``usage`` / ``finish_reason`` to fail closed when dense JSON,
    Base64/JWT tokens, or multi-diacritic Vietnamese tokenize higher under BPE.
    """
    if enabled is not True:
        raise ValueError("cloud context is disabled")
    if not (positive_count(max_context_tokens) and positive_count(max_output_tokens)
            and max_output_tokens <= max_context_tokens):
        raise ValueError("invalid cloud capability limits")
    if not isinstance(model, str) or not model.strip() or not callable(transport):
        raise ValueError("cloud model and transport must be provided")
    if not isinstance(system_prompt, str) or not isinstance(sanitized_context, str):
        raise ValueError("cloud requires text messages")
    if schema is not None and not (isinstance(schema, dict) and schema.get("type") == "object"
                                   and callable(parse_output)):
        raise ValueError("custom cloud schema requires an output parser")
    if schema is None and parse_output is not None:
        raise ValueError("custom cloud parser requires an output schema")
    schema = WINDOW_OUTPUT_SCHEMA if schema is None else schema
    started = perf_counter()
    messages = [{"role": "system", "content": system_prompt}, {"role": "user", "content": sanitized_context}]
    budget = plan_context(messages, schema, max_context_tokens, max_output_tokens)
    timings = {"prompt": round((perf_counter() - started) * 1000, 3), "model": None, "ttfb": None}
    provenance = {"provider": "openai_compatible", "context_budget": budget, "timings_ms": timings}
    if budget["output_limit"] < min(MIN_WINDOW_OUTPUT_COUNT, max_output_tokens):
        budget["status"] = "blocked"
        provenance["partial"] = True
        return None, provenance

    parts, finish_reason, usage = [], None, {}
    output_chars = 0
    started = perf_counter()
    for event in transport({
        "model": model, "messages": messages, "max_tokens": budget["output_limit"],
        "temperature": 0, "stream": True, "stream_options": {"include_usage": True},
        "response_format": {"type": "json_schema", "json_schema": {
            "name": "window_analysis", "strict": True, "schema": schema,
        }},
    }):
        if timings["ttfb"] is None:
            timings["ttfb"] = round((perf_counter() - started) * 1000, 3)
        if isinstance(event.get("usage"), dict):
            usage = event["usage"]
        for choice in event.get("choices", []):
            finish_reason = choice.get("finish_reason") or finish_reason
            content = choice.get("delta", {}).get("content")
            if isinstance(content, str):
                output_chars += len(content)
                if output_chars > 65_536:
                    raise ValueError("cloud response exceeds character limit")
                parts.append(content)
    timings["model"] = round((perf_counter() - started) * 1000, 3)
    budget["input_count"] = positive_count(usage.get("prompt_tokens"))
    budget["output_count"] = positive_count(usage.get("completion_tokens"))
    budget["status"] = check_usage(budget, finish_reason, budget["input_count"], budget["output_count"])
    response_text = "".join(parts)
    if parse_output is None:
        result, origin = _parse_window_payload(response_text, language=language)
        valid = origin == "ollama_model"
    else:
        try:
            result = parse_output(response_text)
        except (TypeError, ValueError):
            result = None
        valid = isinstance(result, dict)
    provenance["output_origin"] = "cloud_model" if valid else "local_fallback"
    if not valid and budget["status"] == "within_estimate":
        budget["status"] = "unverified"
    budget["context_truncated"] = budget["status"] == "output_truncated"
    budget["prompt_count_below_estimate"] = prompt_count_below_estimate(budget, budget["input_count"])
    provenance["partial"] = budget["status"] != "within_estimate"
    return result, provenance
