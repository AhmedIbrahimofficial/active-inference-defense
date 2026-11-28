"""Shared import resolution for full and incremental Digital Twin scans."""

from __future__ import annotations

from pathlib import Path
from typing import Any

_JSTS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx")


def build_python_module_map(path_to_id: dict[str, str]) -> dict[str, str]:
    module_map: dict[str, str] = {}
    for raw_path, component_id in path_to_id.items():
        path = raw_path.replace("\\", "/")
        if Path(path).is_absolute() or not path.endswith(".py"):
            continue
        stem = path[:-3].strip("/").replace("/", ".")
        if stem.endswith(".__init__"):
            stem = stem[: -len(".__init__")]
        if stem:
            module_map.setdefault(stem, component_id)
    return module_map


def resolve_python_import(
    source_relative_path: str,
    imp: Any,
    module_map: dict[str, str],
) -> str | None:
    module = (imp.module or "").strip(".")
    candidates: list[str] = []
    if imp.is_relative:
        package_parts = source_relative_path.replace("\\", "/")[:-3].split("/")[:-1]
        remove = max(0, imp.level - 1)
        if remove:
            package_parts = package_parts[:-remove]
        if module:
            candidates.append(".".join([*package_parts, module]))
        else:
            candidates.extend(
                ".".join([*package_parts, name])
                for name in imp.imported_names
                if name != "*"
            )
    elif module:
        candidates.append(module)

    for candidate in candidates:
        if candidate in module_map:
            return module_map[candidate]
        parts = candidate.split(".")
        for length in range(len(parts) - 1, 0, -1):
            prefix = ".".join(parts[:length])
            if prefix in module_map:
                return module_map[prefix]
    return None


def resolve_jsts_import(
    module: str,
    file_dir: Path,
    project_root: Path,
) -> str | None:
    if not module:
        return None
    root = project_root.resolve()
    if module.startswith("@/"):
        candidate = root / "src" / module[2:]
    elif module.startswith("."):
        candidate = file_dir / module
    else:
        return None

    candidates = [candidate]
    if candidate.suffix.lower() not in _JSTS_EXTENSIONS:
        candidates.extend(Path(f"{candidate}{ext}") for ext in _JSTS_EXTENSIONS)
        candidates.extend(candidate / f"index{ext}" for ext in _JSTS_EXTENSIONS)

    for full_path in candidates:
        try:
            resolved = full_path.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            continue
        if resolved.is_file():
            return resolved.relative_to(root).as_posix()
    return None
