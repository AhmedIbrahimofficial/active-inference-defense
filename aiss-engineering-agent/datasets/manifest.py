"""Dataset manifest — describes which datasets to acquire and how.

The manifest is a JSON file that controls dataset acquisition.
It is inspected and modified before any download begins.
Sizes, licenses and relevance are checked before acquisition.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from datasets.models import DatasetName, ManifestEntry

# Default manifest — all datasets with their metadata
# Priority: BugsInPy (1) > BugsJS (2) > CodeSearchNet (3) > SWE-bench Lite (4)
# Defects4J (5, optional cross-language), ManySStuBs4J (6), Big-Vul (7, optional)
_DEFAULT_ENTRIES: list[dict[str, Any]] = [
    {
        "dataset_name": "bugsinpy",
        "enabled": True,
        "source_url": "https://github.com/soarsmu/BugsInPy",
        "source_type": "git",
        "version": "latest",
        "max_records": 100,
        "max_size_mb": 500,
        "languages": ["python"],
        "license": "MIT",
        "priority": 1,
        "notes": "High priority — Python bug benchmark for AISS Engineering Agent",
    },
    {
        "dataset_name": "bugsjs",
        "enabled": True,
        "source_url": "https://github.com/BugsJS/bug-dataset",
        "source_type": "git",
        "version": "latest",
        "max_records": 50,
        "max_size_mb": 1000,
        "languages": ["javascript"],
        "license": "MIT",
        "priority": 2,
        "notes": "JavaScript bug benchmark — prioritize metadata and reproducible cases first",
    },
    {
        "dataset_name": "codesearchnet",
        "enabled": True,
        "source_url": "https://huggingface.co/datasets/irds/codesearchnet",
        "source_type": "huggingface",
        "version": "latest",
        "max_records": 1000,
        "max_size_mb": 500,
        "languages": ["python", "javascript", "typescript", "java", "go", "ruby"],
        "license": "Various — check per-record",
        "priority": 3,
        "notes": "Code + NL description pairs for semantic understanding. Not a bug dataset.",
    },
    {
        "dataset_name": "swebench",
        "enabled": True,
        "source_url": "https://github.com/SWE-bench/SWE-bench",
        "source_type": "git",
        "version": "lite",
        "max_records": 50,
        "max_size_mb": 200,
        "languages": ["python"],
        "license": "MIT",
        "priority": 4,
        "notes": "Start with SWE-bench Lite if resources permit. Do not use entire execution environment as runtime dependency.",
    },
    {
        "dataset_name": "defects4j",
        "enabled": False,
        "source_url": "https://github.com/rjust/defects4j",
        "source_type": "git",
        "version": "latest",
        "max_records": 0,
        "max_size_mb": 500,
        "languages": ["java"],
        "license": "MIT",
        "priority": 5,
        "notes": "Optional cross-language benchmark. Do not prioritize over Python/JS datasets.",
    },
    {
        "dataset_name": "manysstubs4j",
        "enabled": False,
        "source_url": "https://doi.org/10.7488/ds/2628",
        "source_type": "http",
        "version": "latest",
        "max_records": 0,
        "max_size_mb": 200,
        "languages": ["java"],
        "license": "CC-BY",
        "priority": 6,
        "notes": "Single-statement bug fixes. Do not treat every small change as a verified defect.",
    },
    {
        "dataset_name": "bigvul",
        "enabled": False,
        "source_url": "https://github.com/rshariffdeen/Big-Vul",
        "source_type": "git",
        "version": "latest",
        "max_records": 0,
        "max_size_mb": 1000,
        "languages": ["c", "c++"],
        "license": "Various — inspect before use",
        "priority": 7,
        "notes": "Optional security research material. Inspect licensing before using. Not a primary AISS Python/JS dataset.",
    },
]


def default_manifest() -> list[ManifestEntry]:
    """Return the default manifest with all dataset entries."""
    return [ManifestEntry(**entry) for entry in _DEFAULT_ENTRIES]


def load_manifest(path: Path) -> list[ManifestEntry]:
    """Load a manifest from a JSON file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return [ManifestEntry(**entry) for entry in data.get("datasets", [])]


def save_manifest(entries: list[ManifestEntry], path: Path) -> None:
    """Save a manifest to a JSON file."""
    data = {
        "datasets": [entry.model_dump() for entry in entries],
    }
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def enabled_entries(entries: list[ManifestEntry]) -> list[ManifestEntry]:
    """Return only enabled entries, sorted by priority."""
    return sorted(
        [e for e in entries if e.enabled],
        key=lambda e: e.priority,
    )
