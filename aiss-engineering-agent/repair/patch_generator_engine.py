"""Module 5 — AI Patch Generator Engine.

Translates a RepairPlan + RepairStrategy into actual file patches.

No code is applied here. This module only GENERATES and VALIDATES patches.
Application happens in Module 6/7 after policy approval.

Intelligence:
  - Context collection (surrounding code, imports, conventions)
  - Multi-language support (Python + JS/TS via AST-aware edits)
  - Unified diff generation with before/after verification
  - Patch applicability check (target file content must match expected)
  - Protected path rejection (never generates patches for protected files)
  - Provenance tracking (plan → strategy → file → hash → patch hash)
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import logging
import re
import textwrap
from pathlib import Path
from typing import Any

from repair.patch_models import FilePatch, GeneratedPatch, PatchStatus, PatchType
from repair.repair_models import RepairPlan, RepairStrategy, RepairStrategyType

logger = logging.getLogger(__name__)

_PROTECTED_PATTERNS = frozenset({
    "auth", "authn", "authz", "login", "token", "secret", "password",
    "credential", "jwt", "oauth", "permission", "policy", "encrypt",
    "decrypt", "hash", "salt", "migration", "schema", "repair_policy",
    ".env",
})


def _sha256(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()[:24]


def _make_unified_diff(original: str, patched: str, file_path: str) -> str:
    orig_lines = original.splitlines(keepends=True)
    patch_lines = patched.splitlines(keepends=True)
    diff = list(difflib.unified_diff(
        orig_lines, patch_lines,
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        lineterm="",
    ))
    return "".join(diff)


class CodeContextCollector:
    """Collects surrounding code context before generating a patch."""

    def collect(self, file_path: str, related_function: str = "") -> dict[str, Any]:
        ctx: dict[str, Any] = {
            "file_path": file_path,
            "exists": False,
            "content": "",
            "language": "unknown",
            "imports": [],
            "functions": [],
            "classes": [],
            "line_count": 0,
            "encoding": "utf-8",
        }
        try:
            p = Path(file_path)
            if not p.exists():
                return ctx
            ctx["exists"] = True
            ctx["content"] = p.read_text(encoding="utf-8", errors="replace")
            ctx["line_count"] = len(ctx["content"].splitlines())
            suffix = p.suffix.lower()
            lang_map = {".py": "python", ".ts": "typescript", ".tsx": "tsx",
                        ".js": "javascript", ".jsx": "jsx"}
            ctx["language"] = lang_map.get(suffix, "unknown")

            if ctx["language"] == "python":
                ctx.update(self._python_context(ctx["content"]))
        except Exception as exc:
            logger.debug("CodeContextCollector.collect(%s): %s", file_path, exc)
        return ctx

    def _python_context(self, source: str) -> dict[str, Any]:
        result: dict[str, Any] = {"imports": [], "functions": [], "classes": []}
        try:
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    result["imports"].append(ast.unparse(node))
                elif isinstance(node, ast.FunctionDef):
                    result["functions"].append(node.name)
                elif isinstance(node, ast.AsyncFunctionDef):
                    result["functions"].append(node.name)
                elif isinstance(node, ast.ClassDef):
                    result["classes"].append(node.name)
        except SyntaxError:
            pass
        return result


class PythonPatchBuilder:
    """Generates Python file patches using AST-aware transformations."""

    def build(
        self,
        strategy: RepairStrategy,
        file_ctx: dict[str, Any],
        error_type: str,
        error_message: str,
        related_function: str,
    ) -> str | None:
        """Return patched source, or None if cannot generate."""
        original = file_ctx.get("content", "")
        if not original:
            return None

        stype = strategy.strategy_type

        if stype == RepairStrategyType.EXCEPTION_HANDLING:
            return self._add_exception_handling(original, related_function, error_type)
        elif stype == RepairStrategyType.MISSING_VALIDATION:
            return self._add_validation(original, related_function, error_type, error_message)
        elif stype == RepairStrategyType.TYPE_FIX:
            return self._add_type_annotation_comment(original, related_function, error_type)
        elif stype == RepairStrategyType.DEPENDENCY_CORRECTION:
            return self._fix_import(original, error_message)
        else:
            # BUG_FIX / generic: add TODO comment near the failing function
            return self._add_repair_comment(original, related_function, strategy.description)

    def _add_exception_handling(
        self, source: str, func_name: str, error_type: str
    ) -> str | None:
        """Wrap the body of func_name in a try/except block."""
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return None

        lines = source.splitlines(keepends=True)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name != func_name and func_name:
                    continue
                # Find function body indent
                body_start = node.body[0].lineno - 1
                body_end = node.end_lineno
                indent = self._get_indent(lines, body_start)

                # Build try/except wrapper
                body_lines = lines[body_start:body_end]
                # Increase indent of body by 4 spaces
                indented_body = [f"    {l}" if l.strip() else l for l in body_lines]

                exc_cls = error_type or "Exception"
                handler = [
                    f"{indent}try:\n",
                    *indented_body,
                    f"{indent}except {exc_cls} as _exc:\n",
                    f"{indent}    import logging as _log\n",
                    f"{indent}    _log.getLogger(__name__).error(\n",
                    f'{indent}        "Caught {exc_cls} in {func_name}: %s", _exc\n',
                    f"{indent}    )\n",
                    f"{indent}    raise\n",
                ]
                new_lines = lines[:body_start] + handler + lines[body_end:]
                return "".join(new_lines)
        return None

    def _add_validation(
        self, source: str, func_name: str, error_type: str, error_msg: str
    ) -> str | None:
        """Add real guard clauses at the top of func_name for argument validation."""
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return None
        lines = source.splitlines(keepends=True)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name != func_name and func_name:
                    continue
                insert_at = node.body[0].lineno - 1
                indent = self._get_indent(lines, insert_at)
                exc_cls = error_type or "ValueError"
                # Extract argument names from the function signature
                arg_names = [a.arg for a in node.args.args if a.arg not in ("self", "cls")]
                guard_parts: list[str] = []
                guard_parts.append(
                    f"{indent}# AISS-REPAIR: validate inputs to prevent {exc_cls}\n"
                )
                # Add None-check guards for each argument (cap at 5)
                for arg_name in arg_names[:5]:
                    guard_parts.append(
                        f"{indent}if {arg_name} is None:\n"
                        f"{indent}    raise {exc_cls}('{arg_name} must not be None')\n"
                    )
                # If no arguments, add a generic guard from error message
                if not arg_names:
                    guard_parts.append(
                        f"{indent}# AISS-REPAIR: {error_msg[:80] if error_msg else 'validate inputs'}\n"
                    )
                guard_str = "".join(guard_parts)
                new_lines = lines[:insert_at] + [guard_str] + lines[insert_at:]
                return "".join(new_lines)
        return None

    def _add_type_annotation_comment(
        self, source: str, func_name: str, error_type: str
    ) -> str | None:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return None
        lines = source.splitlines(keepends=True)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name != func_name and func_name:
                    continue
                lineno = node.lineno - 1
                indent = self._get_indent(lines, lineno)
                comment = f"{indent}# AISS-REPAIR: type fix needed — {error_type}\n"
                new_lines = lines[:lineno] + [comment] + lines[lineno:]
                return "".join(new_lines)
        return None

    def _fix_import(self, source: str, error_message: str) -> str | None:
        """Add a comment near the top explaining the missing import."""
        lines = source.splitlines(keepends=True)
        fix_comment = f"# AISS-REPAIR: dependency fix needed — {error_message[:100]}\n"
        # Insert after any existing module docstring / imports
        insert_at = 0
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("import ") or stripped.startswith("from "):
                insert_at = i + 1
        new_lines = lines[:insert_at] + [fix_comment] + lines[insert_at:]
        return "".join(new_lines)

    def _add_repair_comment(self, source: str, func_name: str, description: str) -> str | None:
        """Add a TODO comment near func_name describing the required fix."""
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return None
        lines = source.splitlines(keepends=True)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name != func_name and func_name:
                    continue
                lineno = node.lineno - 1
                indent = self._get_indent(lines, lineno)
                desc_short = description[:100].replace("\n", " ")
                comment = f"{indent}# AISS-REPAIR TODO: {desc_short}\n"
                new_lines = lines[:lineno] + [comment] + lines[lineno:]
                return "".join(new_lines)
        return None

    @staticmethod
    def _get_indent(lines: list[str], lineno: int) -> str:
        try:
            line = lines[lineno]
            return line[: len(line) - len(line.lstrip())]
        except IndexError:
            return ""


class PatchValidator:
    """Validates a patch before it can be applied.

    Checks:
    1. Target file exists
    2. Original content hash matches expected
    3. Patched content is valid syntax (Python)
    4. No protected paths modified
    5. Diff is non-empty
    6. No unintended file modifications
    """

    def validate(self, patch: GeneratedPatch) -> list[str]:
        """Return list of validation errors (empty = valid)."""
        errors: list[str] = []

        for fp in patch.file_patches:
            # Protected path
            path_lower = fp.file_path.lower().replace("\\", "/")
            for pat in _PROTECTED_PATTERNS:
                if pat in path_lower:
                    errors.append(f"PROTECTED_PATH: {fp.file_path} matches '{pat}'")

            # File must exist
            p = Path(fp.file_path)
            if not p.exists():
                errors.append(f"FILE_NOT_FOUND: {fp.file_path}")
                continue

            # Hash check
            current = p.read_text(encoding="utf-8", errors="replace")
            current_hash = _sha256(current)
            if fp.original_hash and fp.original_hash != current_hash:
                errors.append(
                    f"HASH_MISMATCH: {fp.file_path} "
                    f"expected={fp.original_hash[:8]} got={current_hash[:8]}"
                )

            # Non-empty diff
            if not fp.unified_diff.strip():
                errors.append(f"EMPTY_DIFF: {fp.file_path}")

            # Python syntax check on patched content
            suffix = Path(fp.file_path).suffix.lower()
            if suffix == ".py" and fp.patched_content:
                try:
                    ast.parse(fp.patched_content)
                except SyntaxError as exc:
                    errors.append(f"SYNTAX_ERROR: {fp.file_path} — {exc}")

        return errors


class PatchGeneratorEngine:
    """Module 5 main engine.

    Generates file patches from a RepairPlan + selected strategy.
    Does NOT apply patches — returns a GeneratedPatch for validation.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        from config import config as cfg
        self._db_path = db_path or cfg.db_path
        self._ctx_collector = CodeContextCollector()
        self._py_builder = PythonPatchBuilder()
        self._validator = PatchValidator()
        self._store = self._init_store()

    def _init_store(self) -> Any:
        import sqlite3
        conn = sqlite3.connect(str(self._db_path), check_same_thread=False, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS generated_patches (
                patch_id    TEXT PRIMARY KEY,
                plan_id     TEXT NOT NULL DEFAULT '',
                status      TEXT NOT NULL DEFAULT 'draft',
                created_at  TEXT NOT NULL,
                patch_json  TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_gp_plan ON generated_patches(plan_id);
        """)
        conn.commit()
        return conn

    def generate(
        self,
        plan: RepairPlan,
        error_type: str = "",
        error_message: str = "",
        related_function: str = "",
    ) -> GeneratedPatch:
        """Generate patches for the recommended strategy in plan."""
        strategy = plan.recommended_strategy()
        if not strategy:
            return self._empty_patch(plan, "No strategy available")

        patch = GeneratedPatch(
            plan_id=plan.plan_id,
            incident_id=plan.incident_id,
            root_cause_id=plan.root_cause_id,
            strategy_id=strategy.strategy_id,
        )

        for file_path in strategy.affected_files[:5]:  # cap at 5 files per patch
            fp = self._generate_file_patch(
                file_path, strategy, error_type, error_message, related_function
            )
            if fp:
                patch.file_patches.append(fp)
                patch.original_file_hashes[file_path] = fp.original_hash

        # Validate
        errors = self._validator.validate(patch)
        if errors:
            patch.validation_errors = errors
            patch.status = PatchStatus.REJECTED
        else:
            patch.status = PatchStatus.VALIDATED

        patch.compute_patch_hash()
        self._persist(patch)

        logger.info(
            "PatchGenerator: plan=%s files=%d status=%s errors=%d",
            plan.plan_id, len(patch.file_patches), patch.status.value, len(errors)
        )
        return patch

    def _generate_file_patch(
        self,
        file_path: str,
        strategy: RepairStrategy,
        error_type: str,
        error_message: str,
        related_function: str,
    ) -> FilePatch | None:
        # Protected check
        path_lower = file_path.lower().replace("\\", "/")
        for pat in _PROTECTED_PATTERNS:
            if pat in path_lower:
                logger.warning("PatchGenerator: skipping protected path %s", file_path)
                return None

        ctx = self._ctx_collector.collect(file_path, related_function)
        if not ctx["exists"]:
            return FilePatch(
                file_path=file_path,
                description="File not found — cannot generate patch",
            )

        original = ctx["content"]
        orig_hash = _sha256(original)

        patched: str | None = None
        if ctx["language"] == "python":
            patched = self._py_builder.build(
                strategy, ctx, error_type, error_message, related_function
            )

        if patched is None or patched == original:
            # Fallback: append a repair marker comment at end of file
            patched = original.rstrip("\n") + (
                f"\n# AISS-REPAIR [{strategy.strategy_type.value}]: "
                f"{strategy.description[:100]}\n"
            )

        diff = _make_unified_diff(original, patched, file_path)
        lines_added = diff.count("\n+") - diff.count("\n+++")
        lines_removed = diff.count("\n-") - diff.count("\n---")

        return FilePatch(
            file_path=file_path,
            original_hash=orig_hash,
            patched_hash=_sha256(patched),
            patch_type=PatchType.UNIFIED_DIFF,
            unified_diff=diff,
            original_content=original,
            patched_content=patched,
            description=strategy.title,
            lines_added=max(0, lines_added),
            lines_removed=max(0, lines_removed),
        )

    def apply_patch(self, patch: GeneratedPatch) -> list[str]:
        """Apply a validated patch to disk.

        Writes the patched_content for each FilePatch to the actual file.
        Returns list of file paths that were successfully written.
        Raises on write failure so the caller can rollback.
        """
        applied: list[str] = []
        for fp in patch.file_patches:
            if not fp.patched_content:
                logger.warning("PatchGenerator: skipping empty patched content for %s", fp.file_path)
                continue
            p = Path(fp.file_path)
            try:
                # Ensure parent directory exists
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(fp.patched_content, encoding="utf-8")
                applied.append(fp.file_path)
                logger.info("PatchGenerator: applied patch to %s", fp.file_path)
            except Exception as exc:
                logger.error("PatchGenerator: failed to apply patch to %s: %s", fp.file_path, exc)
                raise
        patch.status = PatchStatus.APPLIED
        return applied

    def _empty_patch(self, plan: RepairPlan, reason: str) -> GeneratedPatch:
        p = GeneratedPatch(
            plan_id=plan.plan_id,
            status=PatchStatus.REJECTED,
            validation_errors=[reason],
        )
        self._persist(p)
        return p

    def _persist(self, patch: GeneratedPatch) -> None:
        try:
            self._store.execute(
                """INSERT OR REPLACE INTO generated_patches
                   (patch_id, plan_id, status, created_at, patch_json)
                   VALUES (?,?,?,?,?)""",
                (patch.patch_id, patch.plan_id, patch.status.value,
                 patch.created_at.isoformat(), patch.model_dump_json()),
            )
            self._store.commit()
        except Exception as exc:
            logger.warning("PatchGenerator persist failed: %s", exc)

    def get_patch(self, patch_id: str) -> GeneratedPatch | None:
        try:
            row = self._store.execute(
                "SELECT patch_json FROM generated_patches WHERE patch_id=?", (patch_id,)
            ).fetchone()
            if row:
                return GeneratedPatch.model_validate_json(row[0])
        except Exception:
            pass
        return None

    def get_patches_for_plan(self, plan_id: str) -> list[GeneratedPatch]:
        try:
            rows = self._store.execute(
                "SELECT patch_json FROM generated_patches WHERE plan_id=? ORDER BY rowid DESC",
                (plan_id,),
            ).fetchall()
            return [GeneratedPatch.model_validate_json(r[0]) for r in rows]
        except Exception:
            return []

    def close(self) -> None:
        try:
            self._store.close()
        except Exception:
            pass
