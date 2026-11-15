"""Semantic code understanding — infers the purpose of code entities.

Combines: identifier names, docstrings, decorators, type annotations,
AST patterns and call relationships to produce a structured SemanticDescription.

Every inference includes:
  - inferred_purpose (human-readable string)
  - confidence (AnalysisConfidence enum)
  - inference_method (what was used)
  - supporting_evidence (list of text snippets)
  - uncertainty_notes (caveats)

Comments and docstrings are NOT treated as proof of actual behavior.
"""

from __future__ import annotations

import re
from typing import Any

from intelligence.code.code_models import (
    AnalysisConfidence,
    CodeEntity,
    SemanticDescription,
)

# Heuristic patterns for name-based inference
_VERB_MAP: dict[str, str] = {
    r"\bget_?\b": "retrieves",
    r"\bfetch_?\b": "fetches",
    r"\bset_?\b": "sets",
    r"\bcreate_?\b": "creates",
    r"\bbuild_?\b": "builds",
    r"\bparse_?\b": "parses",
    r"\bvalidate_?\b": "validates",
    r"\bcheck_?\b": "checks",
    r"\bprocess_?\b": "processes",
    r"\bhandle_?\b": "handles",
    r"\brun_?\b": "runs",
    r"\bexecute_?\b": "executes",
    r"\banalyze_?\b|analyze_?\b": "analyzes",
    r"\bingest_?\b": "ingests",
    r"\binfer_?\b": "infers",
    r"\bscore_?\b": "scores",
    r"\brank_?\b": "ranks",
    r"\bload_?\b": "loads",
    r"\bsave_?\b": "saves",
    r"\bupdate_?\b": "updates",
    r"\bdelete_?\b|remove_?\b": "removes",
    r"\blist_?\b": "lists",
    r"\bfilter_?\b": "filters",
    r"\bsearch_?\b": "searches",
    r"\bcompute_?\b|calculate_?\b": "computes",
    r"\bformat_?\b": "formats",
    r"\bconvert_?\b|transform_?\b": "transforms",
    r"\bsend_?\b|emit_?\b|publish_?\b": "sends",
    r"\breceive_?\b|consume_?\b": "consumes",
    r"\bconnect_?\b": "connects",
    r"\bdisconnect_?\b|close_?\b": "closes",
    r"\binitialize_?\b|init_?\b|setup_?\b": "initializes",
    r"\bshutdown_?\b|teardown_?\b": "shuts down",
    r"\bregister_?\b": "registers",
    r"\bderegister_?\b|unregister_?\b": "deregisters",
    r"\bnotify_?\b": "notifies",
    r"\bmonitor_?\b|watch_?\b": "monitors",
    r"\bdetect_?\b": "detects",
    r"\brepair_?\b|fix_?\b": "repairs",
    r"\bdiagnose_?\b": "diagnoses",
    r"\btest_?\b": "tests",
    r"\bassert_?\b": "asserts",
    r"\breset_?\b": "resets",
    r"\bmerge_?\b": "merges",
    r"\bsplit_?\b": "splits",
    r"\bcompress_?\b|encode_?\b": "encodes",
    r"\bdecompress_?\b|decode_?\b": "decodes",
    r"\brender_?\b": "renders",
    r"\bserialize_?\b|marshal_?\b": "serializes",
    r"\bdeserialize_?\b|unmarshal_?\b": "deserializes",
}

_SECURITY_PATTERNS: frozenset[str] = frozenset({
    "auth", "authenticate", "authorize", "permission", "role",
    "token", "jwt", "oauth", "login", "logout", "credential",
    "password", "hash", "encrypt", "decrypt", "sign", "verify",
    "sanitize", "escape", "validate_input",
})

_ASYNC_INDICATORS: frozenset[str] = frozenset({
    "async", "await", "callback", "promise", "observable",
    "queue", "stream", "event",
})


def _snake_to_words(name: str) -> list[str]:
    """Split snake_case or camelCase into word tokens."""
    # Insert space before uppercase runs (camelCase)
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    name = re.sub(r"([a-z\d])([A-Z])", r"\1 \2", name)
    return [w.lower() for w in re.split(r"[_\s]+", name) if w]


class SemanticAnalyzer:
    """Infers semantic purpose of code entities from multiple signals."""

    def analyze_entity(self, entity: CodeEntity) -> SemanticDescription:
        """Return a SemanticDescription for one entity."""
        desc = SemanticDescription(entity_id=entity.entity_id)
        evidence: list[str] = []
        notes: list[str] = []

        # Layer 1: docstring (highest weight, but not proof of behavior)
        if entity.docstring and len(entity.docstring.strip()) > 10:
            purpose = self._summarize_docstring(entity.docstring)
            if purpose:
                desc.inferred_purpose = purpose
                desc.inference_method = "docstring"
                evidence.append(f"docstring: {entity.docstring[:100]}")
                desc.confidence = AnalysisConfidence.MEDIUM
                notes.append(
                    "Docstring describes intent but may not reflect actual behavior."
                )

        # Layer 2: decorator-based inference
        decorator_purpose = self._infer_from_decorators(entity.decorators)
        if decorator_purpose:
            if not desc.inferred_purpose:
                desc.inferred_purpose = decorator_purpose
                desc.inference_method = "decorator"
                desc.confidence = AnalysisConfidence.MEDIUM
            evidence.append(f"decorators: {entity.decorators}")

        # Layer 3: name-based inference (always run)
        name_purpose, name_conf = self._infer_from_name(entity.name, entity.entity_type)
        if name_purpose:
            if not desc.inferred_purpose:
                desc.inferred_purpose = name_purpose
                desc.inference_method = "name_analysis"
                desc.confidence = name_conf
            else:
                # Augment existing purpose
                evidence.append(f"name analysis: {name_purpose}")
                if desc.inference_method in ("docstring", "decorator"):
                    desc.inference_method = "combined"
                    if desc.confidence == AnalysisConfidence.MEDIUM:
                        desc.confidence = AnalysisConfidence.HIGH

        # Layer 4: type annotation hints
        type_purpose = self._infer_from_types(entity)
        if type_purpose:
            evidence.append(f"return type: {type_purpose}")

        # Layer 5: async marker
        if entity.is_async:
            evidence.append("async function — involves I/O or concurrent operations")
            notes.append("Async marker indicates possible I/O or concurrency.")

        # Layer 6: security sensitivity
        words = set(_snake_to_words(entity.name))
        if words & _SECURITY_PATTERNS:
            notes.append("Name suggests security-sensitive logic — verify carefully.")

        # Fallback
        if not desc.inferred_purpose:
            desc.inferred_purpose = f"{entity.entity_type} '{entity.name}'"
            desc.inference_method = "name_fallback"
            desc.confidence = AnalysisConfidence.UNKNOWN
            notes.append("No strong inference signal available.")

        desc.supporting_evidence = evidence
        desc.uncertainty_notes = notes
        return desc

    def analyze_entities(self, entities: list[CodeEntity]) -> list[SemanticDescription]:
        return [self.analyze_entity(e) for e in entities
                if e.entity_type in ("function", "method", "class")]

    # ── Inference layers ───────────────────────────────────────────────

    def _summarize_docstring(self, docstring: str) -> str:
        """Return the first meaningful sentence of a docstring."""
        clean = docstring.strip().strip("\"'").strip()
        # Take first line/sentence
        lines = [l.strip() for l in clean.splitlines() if l.strip()]
        if not lines:
            return ""
        first = lines[0]
        # Trim at first sentence boundary
        for punct in (".", "!", "?"):
            idx = first.find(punct)
            if 0 < idx < len(first) - 1:
                return first[:idx + 1]
        return first[:160]

    def _infer_from_decorators(self, decorators: list[str]) -> str:
        """Infer purpose from known decorators."""
        for dec in decorators:
            d = dec.lower()
            if any(x in d for x in ("route", "get", "post", "put", "delete", "patch", "api")):
                return "HTTP route handler"
            if "property" in d:
                return "property accessor"
            if "staticmethod" in d:
                return "static utility method"
            if "classmethod" in d:
                return "class-level factory or utility"
            if any(x in d for x in ("cache", "lru_cache", "memoize")):
                return "memoized/cached function"
            if any(x in d for x in ("pytest.fixture", "fixture")):
                return "test fixture"
            if any(x in d for x in ("pytest.mark", "parametrize")):
                return "parametrized test"
            if any(x in d for x in ("celery", "task", "shared_task")):
                return "asynchronous background task"
            if any(x in d for x in ("login_required", "require_auth", "authenticated")):
                return "authentication-protected handler"
            if any(x in d for x in ("override", "abstractmethod")):
                return "abstract method override"
        return ""

    def _infer_from_name(
        self, name: str, entity_type: str
    ) -> tuple[str, AnalysisConfidence]:
        """Infer purpose from function/class name using verb map + word tokens."""
        words = _snake_to_words(name)
        if not words:
            return "", AnalysisConfidence.UNKNOWN

        # Find the first matching verb
        verb: str = ""
        for pattern, action in _VERB_MAP.items():
            if re.search(pattern, "_".join(words)):
                verb = action
                break

        # Subject = remaining words after verb
        subject_words = [w for w in words if w not in {"_", ""}]

        if verb:
            subject = " ".join(subject_words[1:]) if len(subject_words) > 1 else entity_type
            purpose = f"{verb} {subject}".strip()
            return purpose, AnalysisConfidence.LOW
        elif entity_type == "class":
            subject = " ".join(words)
            return f"class representing {subject}", AnalysisConfidence.LOW
        elif words[0] in ("is", "has", "can", "should", "will", "did"):
            return f"predicate checking {' '.join(words[1:])}", AnalysisConfidence.LOW
        elif entity_type == "function" and words:
            return f"function '{name}'", AnalysisConfidence.UNKNOWN

        return "", AnalysisConfidence.UNKNOWN

    def _infer_from_types(self, entity: CodeEntity) -> str:
        """Augment description from return type annotations."""
        rt = entity.return_type.strip()
        if not rt or rt in ("None", "void"):
            return ""
        if "bool" in rt:
            return f"bool — predicate or validation result"
        if any(x in rt for x in ("list", "List", "Iterable", "Generator")):
            return "collection return type"
        if any(x in rt for x in ("dict", "Dict", "Mapping")):
            return "mapping return type"
        if "Optional" in rt or rt.startswith("?"):
            return "may return None"
        return rt
