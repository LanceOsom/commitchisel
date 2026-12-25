"""Compact code symbol mapper for Python (AST) and JS/TS (regex)."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".commitchisel",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
    }
)

JS_TS_EXTS = frozenset({".js", ".ts", ".jsx", ".tsx"})

_JS_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "else",
        "do",
        "try",
        "finally",
        "new",
        "typeof",
        "delete",
        "throw",
        "case",
        "await",
    }
)

_JS_CLASS_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+"
    r"([A-Za-z_$][\w$]*(?:\s+extends\s+[A-Za-z_$][\w$.<>]*)?)"
)
_JS_FUNC_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(async\s+)?function\s*\*?\s*"
    r"([A-Za-z_$][\w$]*)\s*(\([^)]*\))"
)
_JS_ARROW_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*"
    r"(?::[^=]+)?=\s*(async\s+)?(?:function\s*\*?\s*)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=>{]+)?=>"
)
_JS_FUNC_EXPR_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*"
    r"(?::[^=]+)?=\s*(async\s+)?function\s*\*?\s*(\([^)]*\))"
)
_JS_METHOD_RE = re.compile(
    r"^\s+(?:(?:public|private|protected|static|readonly|override|abstract|get|set)\s+)*"
    r"(async\s+)?([A-Za-z_$][\w$]*)\s*(\([^)]*\))\s*(?::\s*[^{;]+)?\{"
)


def _format_py_func(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    prefix: str = "",
) -> tuple[str, str]:
    is_async = isinstance(node, ast.AsyncFunctionDef)
    if prefix:
        kind = "async method" if is_async else "method"
        name = f"{prefix}.{node.name}"
    else:
        kind = "async def" if is_async else "def"
        name = node.name
    args = ast.unparse(node.args)
    ret = f" -> {ast.unparse(node.returns)}" if node.returns is not None else ""
    return kind, f"{name}({args}){ret}"


def _extract_python_symbols(file_path: Path, rel_path: str) -> list[tuple[str, int, str, str]]:
    try:
        source = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    try:
        tree = ast.parse(source, filename=str(file_path))
    except SyntaxError as exc:
        lineno = exc.lineno or 1
        return [(rel_path, lineno, "error", f"SyntaxError: {exc.msg}")]

    entries: list[tuple[str, int, str, str]] = []

    def visit_body(stmts: list[ast.stmt], class_prefix: str = "") -> None:
        for node in stmts:
            if isinstance(node, ast.ClassDef):
                bases = [ast.unparse(base) for base in node.bases]
                base_str = f"({', '.join(bases)})" if bases else ""
                full_name = f"{class_prefix}.{node.name}" if class_prefix else node.name
                entries.append((rel_path, node.lineno, "class", f"{full_name}{base_str}"))
                visit_body(node.body, class_prefix=full_name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                kind, sig = _format_py_func(node, prefix=class_prefix)
                entries.append((rel_path, node.lineno, kind, sig))

    visit_body(tree.body)
    return entries


def _extract_js_ts_symbols(file_path: Path, rel_path: str) -> list[tuple[str, int, str, str]]:
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    entries: list[tuple[str, int, str, str]] = []
    current_class: str | None = None
    class_brace_depth = 0
    in_block_comment = False

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line
        stripped = line.strip()

        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped[2:]:
                in_block_comment = True
            continue
        if not stripped or stripped.startswith("//"):
            continue

        code_part = line.split("//", 1)[0]

        cls_match = _JS_CLASS_RE.match(code_part)
        if cls_match:
            cls_sig = cls_match.group(1).strip()
            current_class = cls_sig.split()[0]
            class_brace_depth = code_part.count("{") - code_part.count("}")
            entries.append((rel_path, lineno, "class", cls_sig))
            continue

        func_match = _JS_FUNC_RE.match(code_part)
        if func_match:
            is_async = bool(func_match.group(1))
            kind = "async function" if is_async else "function"
            entries.append((rel_path, lineno, kind, f"{func_match.group(2)}{func_match.group(3)}"))
        else:
            arrow_match = _JS_ARROW_RE.match(code_part) or _JS_FUNC_EXPR_RE.match(code_part)
            if arrow_match:
                is_async = bool(arrow_match.group(2))
                params = arrow_match.group(3)
                if not params.startswith("("):
                    params = f"({params})"
                kind = "async function" if is_async else "function"
                entries.append((rel_path, lineno, kind, f"{arrow_match.group(1)}{params}"))
            elif current_class is not None and class_brace_depth > 0:
                method_match = _JS_METHOD_RE.match(code_part)
                if method_match:
                    name = method_match.group(2)
                    if name not in _JS_CONTROL_KEYWORDS:
                        is_async = bool(method_match.group(1))
                        kind = "async method" if is_async else "method"
                        entries.append(
                            (
                                rel_path,
                                lineno,
                                kind,
                                f"{current_class}.{name}{method_match.group(3)}",
                            )
                        )

        if current_class is not None:
            class_brace_depth += code_part.count("{") - code_part.count("}")
            if class_brace_depth <= 0:
                current_class = None
                class_brace_depth = 0

    return entries


def _iter_source_files(root: Path) -> list[tuple[Path, str]]:
    if root.is_file():
        return [(root, root.name)]

    files: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")
        )
        for filename in sorted(filenames):
            ext = Path(filename).suffix.lower()
            if ext == ".py" or ext in JS_TS_EXTS:
                full_path = Path(dirpath) / filename
                rel_path = full_path.relative_to(root).as_posix()
                files.append((full_path, rel_path))
    return files


def map(
    path: str | os.PathLike[str] = ".",
    query: str | None = None,
    max_lines: int = 120,
) -> str:
    """Return compact `relpath:line | kind signature` lines for Python and JS/TS files."""
    root = Path(path).expanduser().resolve()
    if not root.exists():
        return f"error: path not found: {path}"

    entries: list[tuple[str, int, str, str]] = []
    for full_path, rel_path in _iter_source_files(root):
        if full_path.suffix.lower() == ".py":
            entries.extend(_extract_python_symbols(full_path, rel_path))
        else:
            entries.extend(_extract_js_ts_symbols(full_path, rel_path))

    q = query.strip().lower() if query else None
    lines: list[str] = []
    for rel_path, lineno, kind, sig in entries:
        if q and q not in rel_path.lower() and q not in sig.lower():
            continue
        lines.append(f"{rel_path}:{lineno} | {kind} {sig}")

    if not lines:
        return "(no symbols found)"

    if max_lines is not None and max_lines > 0 and len(lines) > max_lines:
        omitted = len(lines) - max_lines
        lines = lines[:max_lines] + [f"... (+{omitted} omitted lines)"]

    return "\n".join(lines)
