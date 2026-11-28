"""Stable component identity generation for the Digital Twin (Module 1).

Component IDs are deterministic SHA-256-based identifiers derived from the
component's type, source path, and name.  The same component discovered on
consecutive scans always receives the same ID.

Rules:
  - IDs are content-addressed, not random.
  - Changing a component's name or moving it produces a new ID (not silently
    merged with the old one).
  - IDs are URL-safe (hex characters only).
"""

from __future__ import annotations

import hashlib


def make_component_id(
    component_type: str,
    source_path: str,
    name: str,
) -> str:
    """Return a stable 16-character hex ID for a component.

    Parameters
    ----------
    component_type:
        ComponentType string value (e.g. "file", "class", "function").
    source_path:
        Absolute or relative path to the source file.  Normalised to
        forward slashes before hashing.
    name:
        Component name (e.g. class name, function name, file basename).
    """
    normalised_path = source_path.replace("\\", "/")
    key = f"{component_type}:{normalised_path}:{name}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def make_relationship_id(
    source_id: str,
    target_id: str,
    relation_type: str,
    line: int = 0,
) -> str:
    """Return a stable ID for a relationship edge.

    Two relationships between the same pair with the same type at the same
    source line are considered identical.
    """
    key = f"{relation_type}:{source_id}:{target_id}:{line}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]
