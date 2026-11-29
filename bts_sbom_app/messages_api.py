"""Claude Messages API-compatible surface for the BTS-SBOM chat engine (Claude.zip corpus round, 2026-11-29).

The corpus project RCL01 (claude-messages-api) clean-room-rendered the ANTHROPIC MESSAGES WIRE CONTRACT -
request/response shapes, error envelopes, SSE event order - from the public SDK, with an ECHO model inside.
This module adopts that measured CONTRACT for our service with one honest inversion: the answer is NOT an
echo - the caller (server.py) runs the real BTS-SBOM chat engine and hands the answer text in, so a Claude
SDK client pointed at this service performs REAL supply-chain analysis through the Messages wire format.

Contract facts measured from the corpus (reverse/claude-messages-api, verify.py PASS 47/47):
* auth header pair x-api-key / Authorization Bearer; `anthropic-version` header required;
* POST /v1/messages validates model, max_tokens (int >= 1), messages, system, stop_sequences, tools,
  tool_choice, stream:bool; error envelope {"type":"error","error":{type,message}} with request-id header;
* POST /v1/messages/count_tokens -> {"input_tokens": N}; GET /v1/models paginated; 404 envelope otherwise;
* response shape id/type/role/model/content[]/stop_reason/stop_sequence/usage(5 fields);
* SSE order: message_start -> per-block (content_block_start, ping once, content_block_delta*, stop) ->
  message_delta(stop_reason, usage.output_tokens) -> message_stop, frames "event: NAME\\ndata: JSON\\n\\n";
* tokenizer convention of the corpus: ONE TOKEN = ONE whitespace-split WORD (declared, not hidden).

Honest inversions (declared, not silent):
* `model` echoes the caller's requested string (SDKs validate it) and the response additionally carries
  `bts_engine` / `bts_answer_source` naming OUR actual engine - the service never claims to BE Claude;
* tools/tool_choice are accepted and validated but the engine emits TEXT only - stop_reason stays end_turn;
* token counting is the word convention on both sides.
"""
from __future__ import annotations

import json
import re
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple

WORD_SPLIT = re.compile(r"\s+")
_HOST_MODELS: List[Dict[str, Any]] = [
    {"id": "bts-sbom-chat", "display_name": "BTS-SBOM chat engine (supply-chain analysis)", "type": "model"},
    {"id": "bts-sbom-chat-deterministic", "display_name": "BTS-SBOM chat engine (rule lane)", "type": "model"},
]
_VALID_MODELS = {m["id"] for m in _HOST_MODELS}


class ApiError(Exception):
    def __init__(self, status: int, etype: str, message: str):
        super().__init__(message)
        self.status, self.etype, self.message = status, etype, message

    def body(self) -> Dict[str, Any]:
        return {"type": "error", "error": {"type": self.etype, "message": self.message}}


def invalid(message: str) -> ApiError:
    return ApiError(400, "invalid_request_error", message)


def new_request_id() -> str:
    return "req_" + uuid.uuid4().hex[:24]


def count_words(text: str) -> int:
    return len([w for w in WORD_SPLIT.split(text or "") if w])


def word_chunks(text: str, size: int = 3) -> Iterable[str]:
    words = WORD_SPLIT.split(text or "")
    words = [w for w in words if w]
    for i in range(0, len(words), size):
        yield " ".join(words[i:i + size]) + (" " if i + size < len(words) else "")


# ------------------------------------------------------------------ request validation (measured contract)
def _require_object(body: Any) -> None:
    if not isinstance(body, dict):
        raise invalid("Request body must be a JSON object")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _validate_model(body: Dict[str, Any]) -> str:
    if "model" not in body:
        raise invalid("model: Field required")
    m = body["model"]
    if not isinstance(m, str) or not m:
        raise invalid("model: Input should be a valid string")
    if m not in _VALID_MODELS:
        # the requested model name is echoed on the wire; the ENGINE identity travels in bts_engine
        pass
    return m


def _blocks_text(content: Any) -> Tuple[str, bool]:
    """(joined text, had_tool_result) of one message content (string or block list)."""
    if isinstance(content, str):
        return content, False
    if not isinstance(content, list):
        raise invalid("messages: content must be a string or a list of content blocks")
    parts: List[str] = []
    tool_result = False
    for b in content:
        if not isinstance(b, dict) or b.get("type") not in ("text", "tool_result", "tool_use"):
            raise invalid("messages: each content block must be a text/tool_result/tool_use object")
        if b["type"] == "text":
            parts.append(str(b.get("text") or ""))
        elif b["type"] == "tool_result":
            c = b.get("content")
            parts.append("Tool result: " + (c if isinstance(c, str) else json.dumps(c, ensure_ascii=False)))
            tool_result = True
    return "\n".join(parts), tool_result


def validate_messages(messages: Any) -> List[Dict[str, str]]:
    if not isinstance(messages, list) or not messages:
        raise invalid("messages: Field required (a non-empty list)")
    out: List[Dict[str, str]] = []
    for m in messages:
        if not isinstance(m, dict) or m.get("role") not in ("user", "assistant"):
            raise invalid("messages: each message needs role 'user' or 'assistant'")
        text, _tr = _blocks_text(m.get("content"))
        out.append({"role": m["role"], "text": text})
    return out


def validate_system(system: Any) -> str:
    if system is None:
        return ""
    if isinstance(system, str):
        return system
    if isinstance(system, list):
        parts = []
        for b in system:
            if not isinstance(b, dict) or b.get("type") != "text":
                raise invalid("system: each system block must be a text object")
            parts.append(str(b.get("text") or ""))
        return "\n".join(parts)
    raise invalid("system: Input should be a string or a list of text blocks")


def validate_tools(tools: Any) -> List[Dict[str, Any]]:
    if tools is None:
        return []
    if not isinstance(tools, list):
        raise invalid("tools: Input should be a list of tool objects")
    for t in tools:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t["name"]:
            raise invalid("tools: each tool needs a non-empty name")
        if not isinstance(t.get("input_schema", {}), dict):
            raise invalid("tools: input_schema must be an object")
    return tools


def validate_tool_choice(choice: Any, tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    if choice is None:
        return {"type": "auto"}
    if not isinstance(choice, dict) or choice.get("type") not in ("auto", "any", "tool", "none"):
        raise invalid("tool_choice: type must be auto|any|tool|none")
    if choice["type"] == "tool":
        nm = choice.get("name")
        if not isinstance(nm, str) or not any(t["name"] == nm for t in tools):
            raise invalid("tool_choice: name must match one of the provided tools")
    return choice


def count_input_tokens(system: str, messages: List[Dict[str, str]]) -> int:
    """The corpus convention, stated here too: ONE TOKEN = ONE whitespace word; system + every message's
    text (tool definitions are not counted)."""
    total = count_words(system)
    for m in messages:
        total += count_words(m["text"])
    return total


def parse_request(body: Any, require_max_tokens: bool = True) -> Dict[str, Any]:
    _require_object(body)
    req: Dict[str, Any] = {"model": _validate_model(body)}
    if require_max_tokens:
        if "max_tokens" not in body:
            raise invalid("max_tokens: Field required")
        mt = body["max_tokens"]
        if not _is_int(mt):
            raise invalid("max_tokens: Input should be a valid integer")
        if mt < 1:
            raise invalid("max_tokens: Input should be greater than or equal to 1")
        req["max_tokens"] = mt
    else:
        req["max_tokens"] = None
    req["messages"] = validate_messages(body.get("messages"))
    req["system"] = validate_system(body.get("system"))
    stops = body.get("stop_sequences")
    if stops is None:
        stops = []
    if not isinstance(stops, list) or not all(isinstance(x, str) and x for x in stops):
        raise invalid("stop_sequences: Input should be a list of non-empty strings")
    req["stop_sequences"] = stops
    req["tools"] = validate_tools(body.get("tools"))
    req["tool_choice"] = validate_tool_choice(body.get("tool_choice"), req["tools"])
    stream = body.get("stream", False)
    if not isinstance(stream, bool):
        raise invalid("stream: Input should be a valid boolean")
    req["stream"] = stream
    req["input_tokens"] = count_input_tokens(req["system"], req["messages"])
    req["question"] = next((m["text"] for m in reversed(req["messages"]) if m["role"] == "user"), "")
    return req


def apply_limits(text: str, max_tokens: Optional[int], stop_sequences: List[str]) -> Tuple[str, str, Optional[str]]:
    """(text, stop_reason, stop_sequence): stop_sequences truncate first (the FIRST hit wins), then the
    word budget caps at max_tokens."""
    stop_reason, stop_sequence = "end_turn", None
    for s in stop_sequences:
        idx = text.find(s)
        if idx >= 0:
            text = text[:idx]
            stop_reason, stop_sequence = "stop_sequence", s
            break
    if max_tokens is not None:
        words = text.split(" ")
        if len(words) > max_tokens:
            text = " ".join(words[:max_tokens])
            if stop_reason == "end_turn":
                stop_reason = "max_tokens"
    return text, stop_reason, stop_sequence


def build_message(req: Dict[str, Any], answer_text: str, engine: str, answer_source: str) -> Dict[str, Any]:
    """The wire response with OUR engine inside: text comes from the real chat turn, the model field echoes
    the caller's request (SDKs validate it), and bts_engine/bts_answer_source name what ACTUALLY answered."""
    text, stop_reason, stop_sequence = apply_limits(answer_text, req["max_tokens"], req["stop_sequences"])
    return {
        "id": "msg_" + uuid.uuid4().hex[:24],
        "type": "message",
        "role": "assistant",
        "model": req["model"],
        "content": [{"type": "text", "text": text}],
        "stop_reason": stop_reason,
        "stop_sequence": stop_sequence,
        "usage": {
            "input_tokens": req["input_tokens"],
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
            "output_tokens": max(1, count_words(text)),
            "service_tier": "standard",
        },
        "bts_engine": engine,                # honest identity: what actually answered
        "bts_answer_source": answer_source,  # llm / tools / rag / deterministic
    }


def stream_events(message: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    start = dict(message, content=[], stop_reason=None, stop_sequence=None,
                 usage=dict(message["usage"], output_tokens=1))
    out: List[Tuple[str, Dict[str, Any]]] = [("message_start", {"type": "message_start", "message": start})]
    for idx, block in enumerate(message["content"]):
        out.append(("content_block_start", {"type": "content_block_start", "index": idx,
                                            "content_block": {"type": "text", "text": ""}}))
        if idx == 0:
            out.append(("ping", {"type": "ping"}))
        for c in word_chunks(block["text"]):
            out.append(("content_block_delta", {"type": "content_block_delta", "index": idx,
                                                "delta": {"type": "text_delta", "text": c}}))
        out.append(("content_block_stop", {"type": "content_block_stop", "index": idx}))
    out.append(("message_delta", {"type": "message_delta",
                                  "delta": {"stop_reason": message["stop_reason"],
                                            "stop_sequence": message["stop_sequence"]},
                                  "usage": {"output_tokens": message["usage"]["output_tokens"]}}))
    out.append(("message_stop", {"type": "message_stop"}))
    return out


def count_tokens(body: Any) -> Dict[str, int]:
    req = parse_request(body, require_max_tokens=False)
    return {"input_tokens": req["input_tokens"]}


def list_models() -> Dict[str, Any]:
    return {"data": [dict(m) for m in _HOST_MODELS], "has_more": False}


def get_model(model_id: str) -> Dict[str, Any]:
    for m in _HOST_MODELS:
        if m["id"] == model_id:
            return dict(m)
    raise ApiError(404, "not_found_error", "model: unknown model id '%s'" % model_id)
