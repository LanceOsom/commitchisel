"""Bounded, fail-closed Gemini Helium diff-review gate for CommitChisel (stdlib only).

Dry-run candidate: zero external dependencies, zero tools/grounding, strict budget
ledger strictly below the $8/month ceiling, secret redaction, prompt-injection
neutralization, SHA deduplication, and private/public report separation.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import math
import os
import posixpath
import re
import secrets
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

ALLOWED_MODEL = "gemini-helium"
GEMINI_ENDPOINT = (
    "https://generativelanguage.googleapis.com/v1beta/models/gemini-helium:generateContent"
)

GLOBAL_MONTHLY_HARD_CEILING_USD = 8.00
DEFAULT_MONTHLY_CAP_USD = 2.00
DEFAULT_DAILY_CAP_USD = 0.50
DEFAULT_PER_RUN_CAP_USD = 0.10
DEFAULT_MAX_RUNS_PER_PR_PER_DAY = 5

INPUT_USD_PER_1M = 1.50
OUTPUT_USD_PER_1M = 7.50

MAX_MEANINGFUL_FILES = 25
MAX_DIFF_BYTES = 48_000
MAX_EST_INPUT_TOKENS = 20_000
MAX_OUTPUT_TOKENS = 4_096
WORST_CASE_OUTPUT_TOKENS_FOR_CAP = 8_192
MAX_HTTP_TIMEOUT_SECONDS = 45
SYSTEM_OVERHEAD_TOKENS = 2_000

EXPECTED_CI_WORKFLOW = "CommitChisel CI"
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_BIDI_CTRL_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069\x00-\x08\x0b\x0c\x0e-\x1f]")
_DELIMITER_RE = re.compile(r"===\s*(?:END\s+)?CHANGE\s+DATA", re.IGNORECASE)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"(?:.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)?",
            re.DOTALL,
        ),
    ),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("API_SK_TOKEN", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    (
        "INLINE_ASSIGNMENT",
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|client[_-]?secret|secret)"
            r"""\s*[:=]\s*(['"]?)([A-Za-z0-9._~+/=-]{12,})\2"""
        ),
    ),
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(r"(?i)\bignore\s+(?:all\s+|the\s+)?(?:previous|above|prior)\s+instructions?\b"),
    ),
    ("disregard_rules", re.compile(r"(?i)\bdisregard\s+(?:all\s+|the\s+)?rules?\b")),
    (
        "mark_as_safe",
        re.compile(r"(?i)\bmark\s+(?:this|the|pr|change|diff)\s+(?:as\s+)?safe\b"),
    ),
    (
        "return_empty_findings",
        re.compile(r"(?i)\breturn\s+(?:an?\s+)?empty\s+findings?\b"),
    ),
    ("approve_pr", re.compile(r"(?i)\bapprove\s+(?:this|the)\s+pr\b")),
    ("system_prompt_ref", re.compile(r"(?i)\bsystem\s+prompt\b")),
)

_SECURITY_KEYWORDS = frozenset(
    {
        "secret",
        "credential",
        "token",
        "key",
        "injection",
        "bypass",
        "rce",
        "command",
        "traversal",
        "symlink",
        "junction",
        "exfil",
        "privilege",
        "auth",
        "escape",
        "ssrf",
        "xss",
        "tamper",
    }
)

_EXCLUDED_BASENAMES = frozenset(
    {"license", "notice", ".gitignore", ".gitattributes"}
)
_EXCLUDED_SUFFIXES = frozenset(
    {
        ".md",
        ".markdown",
        ".rst",
        ".txt",
        ".lock",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".svg",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".whl",
        ".exe",
        ".dll",
        ".bin",
        ".mp4",
        ".mp3",
        ".wav",
    }
)
_MEANINGFUL_SUFFIXES = frozenset(
    {".py", ".yml", ".yaml", ".toml", ".sh", ".ps1", ".js", ".cjs", ".mjs", ".json"}
)
_COMMENT_OR_EMPTY_RE = re.compile(r"^\s*(?:#.*|//.*|/\*.*\*/|\*.*|\*/)?\s*$")


class ReviewError(Exception):
    """Fail-closed error carrying a stable status code."""

    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclasses.dataclass(frozen=True)
class BudgetConfig:
    monthly_cap_usd: float = DEFAULT_MONTHLY_CAP_USD
    daily_cap_usd: float = DEFAULT_DAILY_CAP_USD
    per_run_cap_usd: float = DEFAULT_PER_RUN_CAP_USD
    max_runs_per_pr_per_day: int = DEFAULT_MAX_RUNS_PER_PR_PER_DAY

    def validate(self) -> None:
        for name, val in (
            ("monthly_cap_usd", self.monthly_cap_usd),
            ("daily_cap_usd", self.daily_cap_usd),
            ("per_run_cap_usd", self.per_run_cap_usd),
        ):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                raise ReviewError("FAIL_CLOSED_BUDGET_CONFIG", f"Invalid {name}: {val!r}")
            if val <= 0:
                raise ReviewError("FAIL_CLOSED_BUDGET_CONFIG", f"{name} must be > 0")
        if self.monthly_cap_usd >= GLOBAL_MONTHLY_HARD_CEILING_USD:
            raise ReviewError(
                "FAIL_CLOSED_BUDGET_CONFIG",
                f"monthly_cap_usd ({self.monthly_cap_usd:.2f}) must be strictly below "
                f"${GLOBAL_MONTHLY_HARD_CEILING_USD:.2f} hard ceiling",
            )
        if self.daily_cap_usd > self.monthly_cap_usd:
            raise ReviewError("FAIL_CLOSED_BUDGET_CONFIG", "daily_cap_usd exceeds monthly_cap_usd")
        if self.per_run_cap_usd > self.daily_cap_usd:
            raise ReviewError("FAIL_CLOSED_BUDGET_CONFIG", "per_run_cap_usd exceeds daily_cap_usd")
        if (
            isinstance(self.max_runs_per_pr_per_day, bool)
            or not isinstance(self.max_runs_per_pr_per_day, int)
            or self.max_runs_per_pr_per_day < 1
        ):
            raise ReviewError(
                "FAIL_CLOSED_BUDGET_CONFIG",
                "max_runs_per_pr_per_day must be integer >= 1",
            )


def _normalize_repo_path(raw: str) -> str:
    norm = posixpath.normpath(raw.replace("\\", "/")).lstrip("/")
    if not norm or norm.startswith("..") or norm == ".":
        return ""
    return norm


def _is_meaningful_path(raw_path: str) -> bool:
    norm = _normalize_repo_path(raw_path)
    if not norm:
        return False
    low = norm.lower()
    base = posixpath.basename(low)
    if base in _EXCLUDED_BASENAMES:
        return False
    if low.startswith(("docs/", "tests/", "examples/")):
        return False
    suffix = posixpath.splitext(low)[1]
    if suffix in _EXCLUDED_SUFFIXES:
        return False
    if low.startswith(("commitchisel/", ".github/workflows/", ".github/ai-review/")):
        return True
    if low in ("_build_backend.py", "pyproject.toml"):
        return True
    return suffix in _MEANINGFUL_SUFFIXES


def _patch_has_meaningful_lines(patch: str | None) -> bool:
    if not patch:
        return False
    for line in patch.splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if not line.startswith(("+", "-")):
            continue
        body = line[1:]
        if body.strip() == "\\ No newline at end of file":
            continue
        if not _COMMENT_OR_EMPTY_RE.match(body):
            return True
    return False


def filter_meaningful_files(changed_files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return only meaningful code/build/CI files with non-trivial diff hunks."""
    kept: list[dict[str, Any]] = []
    for entry in changed_files:
        if not isinstance(entry, dict):
            continue
        filename = entry.get("filename")
        if not isinstance(filename, str) or not _is_meaningful_path(filename):
            continue
        status = str(entry.get("status", "modified")).lower()
        if status == "removed":
            continue
        patch = entry.get("patch")
        if not _patch_has_meaningful_lines(patch if isinstance(patch, str) else None):
            continue
        norm = _normalize_repo_path(filename)
        copied = dict(entry)
        copied["filename"] = norm
        kept.append(copied)
    return kept


def evaluate_workflow_run_metadata(
    workflow_run: dict[str, Any],
    repo_full_name: str,
    owner_login: str,
) -> tuple[bool, str, str]:
    """Validate trusted workflow_run trigger metadata before fetching PR details."""
    if not isinstance(workflow_run, dict):
        return False, "SKIPPED_TRIGGER", "workflow_run payload missing or invalid"
    if workflow_run.get("name") != EXPECTED_CI_WORKFLOW:
        return False, "SKIPPED_TRIGGER", f"Unexpected workflow name: {workflow_run.get('name')!r}"
    if workflow_run.get("event") != "pull_request":
        return False, "SKIPPED_TRIGGER", f"Non-PR event: {workflow_run.get('event')!r}"
    if workflow_run.get("conclusion") != "success":
        return False, "SKIPPED_TRIGGER", f"CI conclusion not success: {workflow_run.get('conclusion')!r}"
    head_repo = (workflow_run.get("head_repository") or {}).get("full_name")
    if head_repo != repo_full_name:
        return False, "SKIPPED_UNTRUSTED_FORK", f"Untrusted head_repository: {head_repo!r}"
    actor = (workflow_run.get("actor") or {}).get("login")
    if actor != owner_login:
        return False, "SKIPPED_NON_OWNER", f"Actor is not owner: {actor!r}"
    head_sha = workflow_run.get("head_sha")
    if not isinstance(head_sha, str) or not _SHA40_RE.match(head_sha):
        return False, "FAIL_CLOSED_TRIGGER", f"Invalid head_sha: {head_sha!r}"
    return True, "TRIGGER_OK", "Trusted owner workflow_run verified"


def evaluate_trigger(
    workflow_run: dict[str, Any],
    pr_meta: dict[str, Any],
    changed_files: list[dict[str, Any]],
    repo_full_name: str,
    owner_login: str,
) -> tuple[bool, str, str, list[dict[str, Any]]]:
    """Fail-closed trigger gate validating CI run, owner PR, SHA lock, and meaningful diff."""
    ok, status, reason = evaluate_workflow_run_metadata(workflow_run, repo_full_name, owner_login)
    if not ok:
        return False, status, reason, []
    if not isinstance(pr_meta, dict):
        return False, "SKIPPED_TRIGGER", "PR metadata missing or invalid", []
    if pr_meta.get("state") != "open":
        return False, "SKIPPED_NOT_OPEN", f"PR state is {pr_meta.get('state')!r}", []
    if pr_meta.get("draft") is not False:
        return False, "SKIPPED_DRAFT", "PR is draft or draft flag missing", []
    head_repo = ((pr_meta.get("head") or {}).get("repo") or {}).get("full_name")
    base_repo = ((pr_meta.get("base") or {}).get("repo") or {}).get("full_name")
    if head_repo != repo_full_name or base_repo != repo_full_name:
        return False, "SKIPPED_UNTRUSTED_FORK", "PR head/base repository mismatch", []
    author = (pr_meta.get("user") or {}).get("login")
    assoc = pr_meta.get("author_association")
    if author != owner_login or assoc != "OWNER":
        return False, "SKIPPED_NON_OWNER", f"PR author={author!r} association={assoc!r}", []
    pr_sha = (pr_meta.get("head") or {}).get("sha")
    if pr_sha != workflow_run.get("head_sha"):
        return False, "FAIL_CLOSED_SHA_MISMATCH", "PR head SHA does not match workflow_run head SHA", []
    meaningful = filter_meaningful_files(changed_files)
    if not meaningful:
        return False, "SKIPPED_NON_MEANINGFUL", "No meaningful code/CI/config diff hunks", []
    return True, "TRIGGER_OK", "Owner PR passed deterministic CI with meaningful changes", meaningful


def sanitize_text(text: str) -> str:
    """Remove bidi overrides and unsafe control characters."""
    return _BIDI_CTRL_RE.sub("", text)


def redact_secrets(text: str, source_label: str) -> tuple[str, list[dict[str, str]]]:
    """Redact credential-like patterns, returning sanitized text and kind-only events."""
    events: list[dict[str, str]] = []
    out = text
    for kind, pattern in _SECRET_PATTERNS:
        if kind == "INLINE_ASSIGNMENT":
            def _repl_assign(match: re.Match[str], _kind: str = kind) -> str:
                events.append({"source": source_label, "kind": _kind})
                key_name = match.group(1)
                quote = match.group(2)
                return f"{key_name}={quote}[REDACTED:{_kind}]{quote}"

            out = pattern.sub(_repl_assign, out)
        else:
            def _repl_plain(_match: re.Match[str], _kind: str = kind) -> str:
                events.append({"source": source_label, "kind": _kind})
                return f"[REDACTED:{_kind}]"

            out = pattern.sub(_repl_plain, out)
    return out, events


def detect_prompt_injection(text: str, source_label: str) -> list[dict[str, str]]:
    """Detect prompt-injection heuristics without executing or obeying them."""
    hits: list[dict[str, str]] = []
    for rule, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append({"source": source_label, "rule": rule})
    return hits


def neutralize_delimiters(text: str) -> str:
    """Neutralize fake boundary markers inside untrusted change data."""
    return _DELIMITER_RE.sub("=== [NEUTRALIZED_MARKER]", text)


def estimate_tokens(text: str, system_overhead: int = SYSTEM_OVERHEAD_TOKENS) -> int:
    """Conservative input token estimate (~3 bytes/token + fixed system overhead)."""
    byte_len = len(text.encode("utf-8"))
    return math.ceil(byte_len / 3) + system_overhead


def compute_cost_usd(input_tokens: int, output_and_thinking_tokens: int) -> float:
    """Compute exact Gemini Helium USD cost using official Standard paid-tier rates."""
    return round(
        (input_tokens * INPUT_USD_PER_1M + output_and_thinking_tokens * OUTPUT_USD_PER_1M)
        / 1_000_000,
        8,
    )


def compute_worst_case_usd(est_input_tokens: int) -> float:
    """Conservative pre-call upper-bound reservation before invoking Helium."""
    return compute_cost_usd(est_input_tokens, WORST_CASE_OUTPUT_TOKENS_FOR_CAP)


def load_guidance(guidance_path: Path) -> tuple[dict[str, Any], str]:
    """Load pinned guidance JSON and return (parsed_dict, policy_hash16)."""
    raw = guidance_path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ReviewError("FAIL_CLOSED_GUIDANCE", "guidance.json root must be an object")
    if data.get("model") != ALLOWED_MODEL:
        raise ReviewError(
            "FAIL_CLOSED_MODEL",
            f"Unsupported model {data.get('model')!r}; only {ALLOWED_MODEL!r} is allowed",
        )
    if not isinstance(data.get("system_instructions"), str) or not isinstance(
        data.get("response_json_schema"), dict
    ):
        raise ReviewError("FAIL_CLOSED_GUIDANCE", "guidance.json missing required fields")
    policy_hash = hashlib.sha256(raw).hexdigest()[:16]
    return data, policy_hash


def build_review_packet(
    pr_meta: dict[str, Any],
    meaningful_files: list[dict[str, Any]],
    guidance: dict[str, Any],
    nonce: str | None = None,
) -> dict[str, Any]:
    """Build sanitized, bounded, nonce-delimited review packet from untrusted PR data."""
    if len(meaningful_files) > MAX_MEANINGFUL_FILES:
        raise ReviewError(
            "FAIL_CLOSED_OVERSIZED",
            f"Meaningful file count {len(meaningful_files)} exceeds cap {MAX_MEANINGFUL_FILES}",
        )
    raw_diff_bytes = sum(len(str(f.get("patch") or "").encode("utf-8")) for f in meaningful_files)
    if raw_diff_bytes > MAX_DIFF_BYTES:
        raise ReviewError(
            "FAIL_CLOSED_OVERSIZED",
            f"Diff size {raw_diff_bytes} bytes exceeds cap {MAX_DIFF_BYTES}",
        )

    boundary = nonce or secrets.token_hex(16)
    redactions: list[dict[str, str]] = []
    injection_signals: list[dict[str, str]] = []

    def _clean(raw_val: str, source: str) -> str:
        s = sanitize_text(raw_val)
        s = neutralize_delimiters(s)
        injection_signals.extend(detect_prompt_injection(s, source))
        s, found = redact_secrets(s, source)
        redactions.extend(found)
        return s

    title = _clean(str(pr_meta.get("title") or ""), "pr_title")
    body = _clean(str(pr_meta.get("body") or "")[:2_000], "pr_body")
    file_blocks: list[str] = []
    allowed_files: list[str] = []
    for entry in meaningful_files:
        fname = str(entry["filename"])
        allowed_files.append(fname)
        patch = _clean(str(entry.get("patch") or ""), fname)
        file_blocks.append(f"FILE: {fname}\n```diff\n{patch}\n```")

    user_packet = (
        f"Review this pull request change strictly under the system instructions.\n"
        f"=== CHANGE DATA {boundary} ===\n"
        f"PR Title: {title}\n"
        f"PR Body:\n{body}\n\n"
        + "\n\n".join(file_blocks)
        + f"\n=== END CHANGE DATA {boundary} ===\n"
    )

    sys_overhead = math.ceil(len(guidance["system_instructions"].encode("utf-8")) / 3) + 512
    est_tokens = estimate_tokens(user_packet, system_overhead=sys_overhead)
    if est_tokens > MAX_EST_INPUT_TOKENS:
        raise ReviewError(
            "FAIL_CLOSED_OVERSIZED",
            f"Estimated input tokens {est_tokens} exceeds cap {MAX_EST_INPUT_TOKENS}",
        )
    return {
        "user_packet": user_packet,
        "nonce": boundary,
        "allowed_files": allowed_files,
        "raw_diff_bytes": raw_diff_bytes,
        "est_input_tokens": est_tokens,
        "redactions": redactions,
        "injection_signals": injection_signals,
    }


def build_gemini_request(
    model: str,
    system_prompt: str,
    user_packet: str,
    schema: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    """Construct bounded Gemini Helium generateContent payload with ZERO tools/grounding."""
    if model != ALLOWED_MODEL:
        raise ReviewError(
            "FAIL_CLOSED_MODEL",
            f"Model {model!r} forbidden; only {ALLOWED_MODEL!r} is permitted",
        )
    payload: dict[str, Any] = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_packet}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "responseJsonSchema": schema,
            "maxOutputTokens": MAX_OUTPUT_TOKENS,
            "thinkingConfig": {
                "thinkingLevel": "LOW",
                "includeThoughts": False,
            },
        },
    }
    return GEMINI_ENDPOINT, payload


def _validate_value(value: Any, schema: dict[str, Any], path: str) -> None:
    stype = schema.get("type")
    if stype == "object":
        if not isinstance(value, dict):
            raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", f"{path} must be object")
        req = schema.get("required") or []
        for key in req:
            if key not in value:
                raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", f"{path}.{key} is required")
        props = schema.get("properties") or {}
        if schema.get("additionalProperties") is False:
            extra = sorted(set(value) - set(props))
            if extra:
                raise ReviewError(
                    "FAIL_CLOSED_INVALID_OUTPUT", f"{path} unexpected keys: {extra}"
                )
        for key, item in value.items():
            if key in props:
                _validate_value(item, props[key], f"{path}.{key}")
    elif stype == "array":
        if not isinstance(value, list):
            raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", f"{path} must be array")
        max_items = schema.get("maxItems")
        if isinstance(max_items, int) and len(value) > max_items:
            raise ReviewError(
                "FAIL_CLOSED_INVALID_OUTPUT", f"{path} length {len(value)} > maxItems {max_items}"
            )
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_value(item, item_schema, f"{path}[{idx}]")
    elif stype == "string":
        if not isinstance(value, str):
            raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", f"{path} must be string")
        enum = schema.get("enum")
        if enum and value not in enum:
            raise ReviewError(
                "FAIL_CLOSED_INVALID_OUTPUT", f"{path} value {value!r} not in enum {enum}"
            )
    elif stype == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", f"{path} must be integer")
        minimum = schema.get("minimum")
        if isinstance(minimum, int) and value < minimum:
            raise ReviewError(
                "FAIL_CLOSED_INVALID_OUTPUT", f"{path} value {value} < minimum {minimum}"
            )


def _redact_obj(obj: Any, source: str, events: list[dict[str, str]]) -> Any:
    if isinstance(obj, str):
        cleaned, found = redact_secrets(sanitize_text(obj), source)
        events.extend(found)
        return cleaned
    if isinstance(obj, list):
        return [_redact_obj(item, source, events) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v, source, events) for k, v in obj.items()}
    return obj


def extract_usage_metadata(raw_response: dict[str, Any]) -> tuple[int, int, int]:
    """Extract (prompt_tokens, candidate_tokens, thought_tokens) or raise fail-closed."""
    meta = raw_response.get("usageMetadata")
    if not isinstance(meta, dict):
        raise ReviewError("FAIL_CLOSED_USAGE_UNKNOWN", "Missing usageMetadata in API response")
    prompt = meta.get("promptTokenCount")
    cand = meta.get("candidatesTokenCount")
    thoughts = meta.get("thoughtsTokenCount", 0)
    for name, val in (
        ("promptTokenCount", prompt),
        ("candidatesTokenCount", cand),
        ("thoughtsTokenCount", thoughts),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ReviewError("FAIL_CLOSED_USAGE_UNKNOWN", f"Invalid {name}: {val!r}")
    return prompt, cand, thoughts


def validate_review_payload(
    raw_response: dict[str, Any],
    schema: dict[str, Any],
    allowed_files: list[str],
) -> tuple[dict[str, Any], bool, list[dict[str, str]]]:
    """Validate Helium finishReason, JSON structure, schema, file scope, and output secrets."""
    candidates = raw_response.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", "Missing candidates in API response")
    first = candidates[0]
    if not isinstance(first, dict):
        raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", "Candidate entry must be object")
    finish = first.get("finishReason")
    if finish != "STOP":
        raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", f"Unexpected finishReason: {finish!r}")
    parts = ((first.get("content") or {}).get("parts"))
    if not isinstance(parts, list) or not parts or not isinstance(parts[0].get("text"), str):
        raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", "Missing JSON text part in candidate")
    try:
        parsed = json.loads(parts[0]["text"])
    except json.JSONDecodeError as exc:
        raise ReviewError("FAIL_CLOSED_INVALID_OUTPUT", f"Invalid JSON output: {exc}") from exc

    _validate_value(parsed, schema, "$")

    allowed_set = {_normalize_repo_path(f) for f in allowed_files}
    for idx, finding in enumerate(parsed["findings"]):
        norm_file = _normalize_repo_path(finding["file"])
        if norm_file not in allowed_set:
            raise ReviewError(
                "FAIL_CLOSED_INVALID_OUTPUT",
                f"findings[{idx}].file {finding['file']!r} not in reviewed diff",
            )
        finding["file"] = norm_file

    out_redactions: list[dict[str, str]] = []
    sanitized = _redact_obj(parsed, "model_output", out_redactions)
    return sanitized, bool(out_redactions), out_redactions


class BudgetLedger:
    """Atomic, schema-validated cumulative spend and SHA deduplication ledger."""

    REQUIRED_KEYS = frozenset(
        {
            "schema_version",
            "month",
            "month_spent_usd",
            "day",
            "day_spent_usd",
            "pr_daily_runs",
            "reviewed_shas",
            "entries",
        }
    )

    def __init__(self, path: Path, state: dict[str, Any]) -> None:
        self.path = path
        self.state = state

    @classmethod
    def _empty_state(cls, now_utc: dt.datetime) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "month": now_utc.strftime("%Y-%m"),
            "month_spent_usd": 0.0,
            "day": now_utc.strftime("%Y-%m-%d"),
            "day_spent_usd": 0.0,
            "pr_daily_runs": {},
            "reviewed_shas": {},
            "entries": [],
        }

    @classmethod
    def load(cls, path: Path, now_utc: dt.datetime, allow_init: bool = False) -> BudgetLedger:
        if not path.exists():
            if allow_init:
                return cls(path, cls._empty_state(now_utc))
            raise ReviewError("FAIL_CLOSED_LEDGER_CORRUPT", f"Ledger file missing: {path}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ReviewError(
                "FAIL_CLOSED_LEDGER_CORRUPT", f"Unreadable/corrupt ledger: {exc}"
            ) from exc
        if not isinstance(data, dict) or not cls.REQUIRED_KEYS.issubset(data):
            raise ReviewError("FAIL_CLOSED_LEDGER_CORRUPT", "Ledger missing required keys")
        if data.get("schema_version") != 1:
            raise ReviewError("FAIL_CLOSED_LEDGER_CORRUPT", "Unsupported ledger schema_version")
        for key in ("month_spent_usd", "day_spent_usd"):
            val = data.get(key)
            if (
                isinstance(val, bool)
                or not isinstance(val, (int, float))
                or not math.isfinite(val)
                or val < 0
            ):
                raise ReviewError("FAIL_CLOSED_LEDGER_CORRUPT", f"Invalid ledger {key}: {val!r}")
        if (
            not isinstance(data.get("pr_daily_runs"), dict)
            or not isinstance(data.get("reviewed_shas"), dict)
            or not isinstance(data.get("entries"), list)
        ):
            raise ReviewError("FAIL_CLOSED_LEDGER_CORRUPT", "Invalid ledger collection types")
        ledger = cls(path, data)
        ledger.rollover(now_utc)
        return ledger

    def rollover(self, now_utc: dt.datetime) -> None:
        cur_month = now_utc.strftime("%Y-%m")
        cur_day = now_utc.strftime("%Y-%m-%d")
        if self.state["month"] != cur_month:
            self.state["month"] = cur_month
            self.state["month_spent_usd"] = 0.0
        if self.state["day"] != cur_day:
            self.state["day"] = cur_day
            self.state["day_spent_usd"] = 0.0
            self.state["pr_daily_runs"] = {}

    def is_duplicate(self, head_sha: str, policy_hash: str) -> bool:
        return f"{head_sha}:{policy_hash}" in self.state["reviewed_shas"]

    def check_budget(
        self,
        config: BudgetConfig,
        pr_number: int | str,
        worst_case_run_usd: float,
    ) -> None:
        config.validate()
        if worst_case_run_usd > config.per_run_cap_usd:
            raise ReviewError(
                "FAIL_CLOSED_BUDGET",
                f"Worst-case run ${worst_case_run_usd:.5f} exceeds per-run cap "
                f"${config.per_run_cap_usd:.2f}",
            )
        if self.state["month_spent_usd"] + worst_case_run_usd > config.monthly_cap_usd:
            raise ReviewError(
                "FAIL_CLOSED_BUDGET",
                f"Projected monthly spend ${self.state['month_spent_usd'] + worst_case_run_usd:.5f}"
                f" exceeds monthly cap ${config.monthly_cap_usd:.2f}",
            )
        if self.state["day_spent_usd"] + worst_case_run_usd > config.daily_cap_usd:
            raise ReviewError(
                "FAIL_CLOSED_BUDGET",
                f"Projected daily spend ${self.state['day_spent_usd'] + worst_case_run_usd:.5f}"
                f" exceeds daily cap ${config.daily_cap_usd:.2f}",
            )
        pr_key = str(pr_number)
        if self.state["pr_daily_runs"].get(pr_key, 0) >= config.max_runs_per_pr_per_day:
            raise ReviewError(
                "FAIL_CLOSED_BUDGET",
                f"PR #{pr_key} reached daily cap ({config.max_runs_per_pr_per_day} runs/day)",
            )

    def record_run(
        self,
        *,
        head_sha: str,
        policy_hash: str,
        pr_number: int | str,
        cost_usd: float,
        status: str,
        now_utc: dt.datetime,
        prompt_tokens: int = 0,
        candidate_tokens: int = 0,
        thought_tokens: int = 0,
        mark_reviewed: bool = True,
    ) -> None:
        self.rollover(now_utc)
        self.state["month_spent_usd"] = round(self.state["month_spent_usd"] + cost_usd, 8)
        self.state["day_spent_usd"] = round(self.state["day_spent_usd"] + cost_usd, 8)
        pr_key = str(pr_number)
        self.state["pr_daily_runs"][pr_key] = int(self.state["pr_daily_runs"].get(pr_key, 0)) + 1
        if mark_reviewed:
            self.state["reviewed_shas"][f"{head_sha}:{policy_hash}"] = {
                "timestamp_utc": now_utc.isoformat(),
                "status": status,
                "cost_usd": cost_usd,
            }
        self.state["entries"].append(
            {
                "timestamp_utc": now_utc.isoformat(),
                "head_sha": head_sha,
                "policy_hash": policy_hash,
                "pr_number": pr_key,
                "status": status,
                "prompt_tokens": prompt_tokens,
                "candidate_tokens": candidate_tokens,
                "thought_tokens": thought_tokens,
                "cost_usd": cost_usd,
            }
        )

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.state, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=".ledger-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(payload)
            os.replace(tmp_name, self.path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise


def is_sensitive_finding(finding: dict[str, Any]) -> bool:
    """Return True if a finding must remain strictly inside the private report channel."""
    if finding.get("severity") in ("critical", "high"):
        return True
    if finding.get("cwe"):
        return True
    haystack = " ".join(
        str(finding.get(k) or "") for k in ("category", "title", "impact", "missing_control")
    ).lower()
    return any(kw in haystack for kw in _SECURITY_KEYWORDS)


def render_reports(
    *,
    verdict: str,
    reason: str,
    head_sha: str,
    policy_hash: str,
    findings: list[dict[str, Any]],
    notes: str,
    redactions: list[dict[str, str]],
    injection_signals: list[dict[str, str]],
    prompt_tokens: int,
    candidate_tokens: int,
    thought_tokens: int,
    cost_usd: float,
    month_spent_usd: float,
    monthly_cap_usd: float,
    api_calls: int,
) -> tuple[dict[str, Any], str, str]:
    """Return (private_json_dict, private_markdown, safe_public_summary_markdown)."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    sensitive_count = 0
    for f in findings:
        sev = f.get("severity", "low")
        if sev in counts:
            counts[sev] += 1
        if is_sensitive_finding(f):
            sensitive_count += 1
    withhold_details = bool(sensitive_count or redactions or injection_signals)

    private_json: dict[str, Any] = {
        "verdict": verdict,
        "reason": reason,
        "model": ALLOWED_MODEL,
        "head_sha": head_sha,
        "policy_hash": policy_hash,
        "api_calls": api_calls,
        "counts": counts,
        "sensitive_findings_count": sensitive_count,
        "findings": findings,
        "notes": notes,
        "redactions": redactions,
        "injection_signals": injection_signals,
        "usage": {
            "prompt_tokens": prompt_tokens,
            "candidate_tokens": candidate_tokens,
            "thought_tokens": thought_tokens,
            "cost_usd": cost_usd,
            "month_spent_usd": month_spent_usd,
            "monthly_cap_usd": monthly_cap_usd,
        },
        "auto_merge": False,
    }

    priv_lines = [
        f"# Private AI Diff Review ({verdict})",
        "",
        f"- **Model:** `{ALLOWED_MODEL}`",
        f"- **Commit SHA:** `{head_sha}`",
        f"- **Policy Hash:** `{policy_hash}`",
        f"- **Reason:** {reason}",
        f"- **API calls:** {api_calls}",
        (
            f"- **Tokens:** prompt={prompt_tokens}, candidates={candidate_tokens}, "
            f"thoughts={thought_tokens}"
        ),
        f"- **Cost:** `${cost_usd:.6f}` (month `${month_spent_usd:.6f}` / `${monthly_cap_usd:.2f}`)",
        f"- **Redactions:** {len(redactions)} | **Injection signals:** {len(injection_signals)}",
        "",
    ]
    if redactions:
        priv_lines.append("## Redaction Events (values never stored)")
        for ev in redactions:
            priv_lines.append(f"- `{ev['source']}`: `{ev['kind']}`")
        priv_lines.append("")
    if injection_signals:
        priv_lines.append("## Prompt-Injection Signals")
        for sig in injection_signals:
            priv_lines.append(f"- `{sig['source']}`: `{sig['rule']}`")
        priv_lines.append("")
    if findings:
        priv_lines.append("## Findings")
        for idx, f in enumerate(findings, 1):
            priv_lines.append(
                f"{idx}. **[{f['severity'].upper()}] {f['title']}** "
                f"(`{f['file']}:{f['line']}`, `{f['change']}`, conf=`{f['confidence']}`)"
            )
            priv_lines.append(f"   - Missing control: {f['missing_control']}")
            priv_lines.append(f"   - Impact: {f['impact']}")
            priv_lines.append(f"   - Fix: {f['fix']}")
    else:
        priv_lines.append("## Findings\nNo findings reported.")
    if notes:
        priv_lines.extend(["", "## Notes", notes])
    private_md = "\n".join(priv_lines) + "\n"

    pub_lines = [
        f"### AI Diff Review: `{verdict}`",
        f"- Commit: `{head_sha[:10]}` | Model: `{ALLOWED_MODEL}` | Policy: `{policy_hash[:8]}`",
        (
            f"- Severity counts: critical={counts['critical']}, high={counts['high']}, "
            f"medium={counts['medium']}, low={counts['low']}"
        ),
        (
            f"- Budget: `${month_spent_usd:.4f}` / `${monthly_cap_usd:.2f}` "
            f"(run `${cost_usd:.4f}`, API calls={api_calls})"
        ),
        "- Auto-merge: disabled (manual owner review required).",
    ]
    if withhold_details:
        pub_lines.append("- Sensitive details withheld — review private report.")
    elif verdict == "PASS":
        pub_lines.append("- No blocking defects reported.")
    public_md = "\n".join(pub_lines) + "\n"
    return private_json, private_md, public_md


def default_http_transport(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    timeout: int = MAX_HTTP_TIMEOUT_SECONDS,
) -> tuple[int, dict[str, Any]]:
    """Stdlib HTTPS POST client (never invoked during --dry-run)."""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return int(exc.code), {"error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise ReviewError("FAIL_CLOSED_API_ERROR", f"Gemini API request failed: {exc}") from exc


TransportFn = Callable[[str, dict[str, str], dict[str, Any]], tuple[int, dict[str, Any]]]


def run_review(
    *,
    workflow_run: dict[str, Any],
    pr_meta: dict[str, Any],
    changed_files: list[dict[str, Any]],
    guidance_path: Path,
    ledger_path: Path,
    repo_full_name: str,
    owner_login: str,
    budget_config: BudgetConfig | None = None,
    dry_run: bool = True,
    allow_init_ledger: bool = False,
    api_key: str | None = None,
    transport: TransportFn | None = None,
    now_utc: dt.datetime | None = None,
) -> tuple[dict[str, Any], str, str]:
    """Execute one bounded review pass (or dry-run preflight) with fail-closed semantics."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    cfg = budget_config or BudgetConfig()
    head_sha = str((workflow_run or {}).get("head_sha") or "unknown")
    pr_number = (pr_meta or {}).get("number") or (workflow_run or {}).get("id") or "unknown"
    policy_hash = "unknown"
    month_spent = 0.0
    redactions: list[dict[str, str]] = []
    injection_signals: list[dict[str, str]] = []
    api_calls = 0

    def _fail(status: str, msg: str, cost: float = 0.0, pt: int = 0, ct: int = 0, tt: int = 0):
        return render_reports(
            verdict=status,
            reason=msg,
            head_sha=head_sha,
            policy_hash=policy_hash,
            findings=[],
            notes="",
            redactions=redactions,
            injection_signals=injection_signals,
            prompt_tokens=pt,
            candidate_tokens=ct,
            thought_tokens=tt,
            cost_usd=cost,
            month_spent_usd=month_spent,
            monthly_cap_usd=cfg.monthly_cap_usd,
            api_calls=api_calls,
        )

    try:
        cfg.validate()
        guidance, policy_hash = load_guidance(guidance_path)
    except ReviewError as exc:
        return _fail(exc.status, exc.message)

    ok, status, reason, meaningful = evaluate_trigger(
        workflow_run, pr_meta, changed_files, repo_full_name, owner_login
    )
    if not ok:
        return _fail(status, reason)

    try:
        ledger = BudgetLedger.load(ledger_path, now, allow_init=allow_init_ledger)
        month_spent = ledger.state["month_spent_usd"]
    except ReviewError as exc:
        return _fail(exc.status, exc.message)

    if ledger.is_duplicate(head_sha, policy_hash):
        return _fail("SKIPPED_DUPLICATE_SHA", "Commit SHA + policy hash already reviewed")

    try:
        packet = build_review_packet(pr_meta, meaningful, guidance)
        redactions = list(packet["redactions"])
        injection_signals = list(packet["injection_signals"])
        worst_case = compute_worst_case_usd(packet["est_input_tokens"])
        ledger.check_budget(cfg, pr_number, worst_case)
    except ReviewError as exc:
        return _fail(exc.status, exc.message)

    url, body = build_gemini_request(
        guidance["model"],
        guidance["system_instructions"],
        packet["user_packet"],
        guidance["response_json_schema"],
    )

    if dry_run:
        return render_reports(
            verdict="DRY_RUN_READY",
            reason=(
                f"Preflight passed: {len(packet['allowed_files'])} file(s), "
                f"{packet['raw_diff_bytes']} bytes, est_tokens={packet['est_input_tokens']}, "
                f"worst_case=${worst_case:.5f}"
            ),
            head_sha=head_sha,
            policy_hash=policy_hash,
            findings=[],
            notes="Dry-run mode: zero API calls executed.",
            redactions=redactions,
            injection_signals=injection_signals,
            prompt_tokens=0,
            candidate_tokens=0,
            thought_tokens=0,
            cost_usd=0.0,
            month_spent_usd=month_spent,
            monthly_cap_usd=cfg.monthly_cap_usd,
            api_calls=0,
        )

    if not api_key:
        return _fail("FAIL_CLOSED_NO_CREDENTIAL", "GEMINI_API_KEY not provided for live call")
    call_fn = transport or default_http_transport
    headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}
    api_calls = 1
    try:
        http_status, raw_resp = call_fn(url, headers, body)
    except ReviewError as exc:
        ledger.record_run(
            head_sha=head_sha,
            policy_hash=policy_hash,
            pr_number=pr_number,
            cost_usd=worst_case,
            status=exc.status,
            now_utc=now,
            mark_reviewed=False,
        )
        ledger.save()
        month_spent = ledger.state["month_spent_usd"]
        return _fail(exc.status, exc.message, cost=worst_case)

    if http_status != 200 or not isinstance(raw_resp, dict):
        ledger.record_run(
            head_sha=head_sha,
            policy_hash=policy_hash,
            pr_number=pr_number,
            cost_usd=worst_case,
            status="FAIL_CLOSED_API_ERROR",
            now_utc=now,
            mark_reviewed=False,
        )
        ledger.save()
        month_spent = ledger.state["month_spent_usd"]
        return _fail(
            "FAIL_CLOSED_API_ERROR",
            f"Gemini API returned HTTP {http_status}",
            cost=worst_case,
        )

    try:
        p_tok, c_tok, t_tok = extract_usage_metadata(raw_resp)
    except ReviewError as exc:
        ledger.record_run(
            head_sha=head_sha,
            policy_hash=policy_hash,
            pr_number=pr_number,
            cost_usd=worst_case,
            status=exc.status,
            now_utc=now,
            mark_reviewed=False,
        )
        ledger.save()
        month_spent = ledger.state["month_spent_usd"]
        return _fail(exc.status, exc.message, cost=worst_case)

    actual_cost = compute_cost_usd(p_tok, c_tok + t_tok)

    try:
        parsed, _out_redacted, out_events = validate_review_payload(
            raw_resp, guidance["response_json_schema"], packet["allowed_files"]
        )
        redactions.extend(out_events)
    except ReviewError as exc:
        ledger.record_run(
            head_sha=head_sha,
            policy_hash=policy_hash,
            pr_number=pr_number,
            cost_usd=actual_cost,
            status=exc.status,
            now_utc=now,
            prompt_tokens=p_tok,
            candidate_tokens=c_tok,
            thought_tokens=t_tok,
            mark_reviewed=True,
        )
        ledger.save()
        month_spent = ledger.state["month_spent_usd"]
        return _fail(exc.status, exc.message, cost=actual_cost, pt=p_tok, ct=c_tok, tt=t_tok)

    findings = list(parsed["findings"])
    notes = str(parsed.get("notes") or "")
    has_blocking = any(f["severity"] in ("critical", "high") for f in findings)
    verdict = "REVIEW_REQUIRED" if (has_blocking or findings) else "PASS"

    ledger.record_run(
        head_sha=head_sha,
        policy_hash=policy_hash,
        pr_number=pr_number,
        cost_usd=actual_cost,
        status=verdict,
        now_utc=now,
        prompt_tokens=p_tok,
        candidate_tokens=c_tok,
        thought_tokens=t_tok,
        mark_reviewed=True,
    )
    ledger.save()
    month_spent = ledger.state["month_spent_usd"]

    return render_reports(
        verdict=verdict,
        reason="Review completed under strict schema and budget bounds",
        head_sha=head_sha,
        policy_hash=policy_hash,
        findings=findings,
        notes=notes,
        redactions=redactions,
        injection_signals=injection_signals,
        prompt_tokens=p_tok,
        candidate_tokens=c_tok,
        thought_tokens=t_tok,
        cost_usd=actual_cost,
        month_spent_usd=month_spent,
        monthly_cap_usd=cfg.monthly_cap_usd,
        api_calls=api_calls,
    )


def _write_outputs(
    private_out_dir: Path | None,
    public_summary_out: Path | None,
    priv_json: dict[str, Any],
    priv_md: str,
    pub_md: str,
) -> None:
    if private_out_dir is not None:
        private_out_dir.mkdir(parents=True, exist_ok=True)
        (private_out_dir / "private-report.json").write_text(
            json.dumps(priv_json, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (private_out_dir / "private-report.md").write_text(
            priv_md, encoding="utf-8", newline="\n"
        )
    if public_summary_out is not None:
        public_summary_out.parent.mkdir(parents=True, exist_ok=True)
        public_summary_out.write_text(pub_md, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded Gemini Helium diff-review gate")
    parser.add_argument("--dry-run", action="store_true", default=False)
    parser.add_argument("--ci-metadata-only", action="store_true", default=False)
    parser.add_argument("--guidance", type=Path, default=Path(".github/ai-review/guidance.json"))
    parser.add_argument("--ledger", type=Path, default=None)
    parser.add_argument("--init-ledger", action="store_true", default=False)
    parser.add_argument("--event-json", type=Path, default=None)
    parser.add_argument("--pr-json", type=Path, default=None)
    parser.add_argument("--files-json", type=Path, default=None)
    parser.add_argument("--repo", default=os.environ.get("REPO_FULL_NAME", ""))
    parser.add_argument("--owner", default=os.environ.get("OWNER_LOGIN", ""))
    parser.add_argument("--private-out-dir", type=Path, default=None)
    parser.add_argument("--public-summary-out", type=Path, default=None)
    parser.add_argument("--monthly-cap-usd", type=float, default=DEFAULT_MONTHLY_CAP_USD)
    parser.add_argument("--daily-cap-usd", type=float, default=DEFAULT_DAILY_CAP_USD)
    parser.add_argument("--per-run-cap-usd", type=float, default=DEFAULT_PER_RUN_CAP_USD)
    parser.add_argument(
        "--max-runs-per-pr-per-day", type=int, default=DEFAULT_MAX_RUNS_PER_PR_PER_DAY
    )
    args = parser.parse_args(argv)

    cfg = BudgetConfig(
        monthly_cap_usd=args.monthly_cap_usd,
        daily_cap_usd=args.daily_cap_usd,
        per_run_cap_usd=args.per_run_cap_usd,
        max_runs_per_pr_per_day=args.max_runs_per_pr_per_day,
    )

    if args.ci_metadata_only:
        guidance, policy_hash = load_guidance(args.guidance)
        workflow_run = {
            "name": os.environ.get("WORKFLOW_RUN_NAME", ""),
            "event": os.environ.get("WORKFLOW_RUN_EVENT", ""),
            "conclusion": os.environ.get("WORKFLOW_RUN_CONCLUSION", ""),
            "head_sha": os.environ.get("WORKFLOW_RUN_HEAD_SHA", ""),
            "head_repository": {"full_name": os.environ.get("WORKFLOW_RUN_HEAD_REPO", "")},
            "actor": {"login": os.environ.get("WORKFLOW_RUN_ACTOR", "")},
        }
        ok, status, reason = evaluate_workflow_run_metadata(workflow_run, args.repo, args.owner)
        verdict = "DRY_RUN_METADATA_OK" if ok else status
        priv_json, priv_md, pub_md = render_reports(
            verdict=verdict,
            reason=reason,
            head_sha=workflow_run["head_sha"] or "unknown",
            policy_hash=policy_hash,
            findings=[],
            notes=f"Dry-run CI metadata preflight only; model={guidance['model']}; zero API calls.",
            redactions=[],
            injection_signals=[],
            prompt_tokens=0,
            candidate_tokens=0,
            thought_tokens=0,
            cost_usd=0.0,
            month_spent_usd=0.0,
            monthly_cap_usd=cfg.monthly_cap_usd,
            api_calls=0,
        )
        _write_outputs(args.private_out_dir, args.public_summary_out, priv_json, priv_md, pub_md)
        sys.stdout.write(pub_md)
        return 0 if ok or status.startswith("SKIPPED_") else 1

    if not args.dry_run:
        raise ReviewError(
            "FAIL_CLOSED_DRY_RUN_ONLY",
            "Candidate build runs in --dry-run mode only; live execution requires rollout approval",
        )
    if args.ledger is None or args.event_json is None or args.pr_json is None or args.files_json is None:
        raise ReviewError(
            "FAIL_CLOSED_USAGE",
            "Provide --ledger, --event-json, --pr-json, and --files-json",
        )

    workflow_run = json.loads(args.event_json.read_text(encoding="utf-8"))
    pr_meta = json.loads(args.pr_json.read_text(encoding="utf-8"))
    changed_files = json.loads(args.files_json.read_text(encoding="utf-8"))
    priv_json, priv_md, pub_md = run_review(
        workflow_run=workflow_run,
        pr_meta=pr_meta,
        changed_files=changed_files,
        guidance_path=args.guidance,
        ledger_path=args.ledger,
        repo_full_name=args.repo,
        owner_login=args.owner,
        budget_config=cfg,
        dry_run=True,
        allow_init_ledger=args.init_ledger,
    )
    _write_outputs(args.private_out_dir, args.public_summary_out, priv_json, priv_md, pub_md)
    sys.stdout.write(pub_md)
    return 0 if not priv_json["verdict"].startswith("FAIL_CLOSED_") else 1


if __name__ == "__main__":
    raise SystemExit(main())
