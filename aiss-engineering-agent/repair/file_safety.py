from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path


def canonical_target(project_root: Path, file_path: str) -> Path:
    root = Path(project_root).resolve()
    candidate = Path(file_path)
    if not candidate.is_absolute():
        candidate = root / candidate
    target = candidate.resolve(strict=False)
    if target == root or not target.is_relative_to(root):
        raise ValueError(f"Repair target is outside the project root: {file_path}")
    if target.exists() and not target.is_file():
        raise ValueError(f"Repair target is not a regular file: {file_path}")
    return target


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path: Path) -> str:
    return hash_bytes(path.read_bytes())


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o600
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def apply_transaction(
    updates: list[tuple[Path, bytes | None, str | None]],
    expected_original_hashes: dict[Path, str] | None = None,
) -> None:
    """Stage all writes, replace per file, verify, and restore caught failures."""
    staged: list[tuple[Path, Path | None, bytes | None, str | None]] = []
    replaced: list[tuple[Path, bytes | None]] = []
    seen: set[Path] = set()
    try:
        for target, data, expected_hash in updates:
            if target in seen:
                raise ValueError(f"Duplicate repair target: {target}")
            seen.add(target)
            if target.exists() and not target.is_file():
                raise ValueError(f"Repair target is not a regular file: {target}")
            original = target.read_bytes() if target.exists() else None
            if expected_original_hashes is not None:
                expected_original = expected_original_hashes.get(target)
                actual_original = hash_bytes(original) if original is not None else None
                if actual_original != expected_original:
                    raise ValueError(f"Pre-write hash verification failed: {target}")

            temporary: Path | None = None
            if data is not None:
                target.parent.mkdir(parents=True, exist_ok=True)
                mode = stat.S_IMODE(target.stat().st_mode) if target.exists() else 0o600
                fd, temporary_name = tempfile.mkstemp(
                    prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
                )
                temporary = Path(temporary_name)
                try:
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(data)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.chmod(temporary, mode)
                except Exception:
                    temporary.unlink(missing_ok=True)
                    raise
            staged.append((target, temporary, original, expected_hash))

        for target, temporary, original, _expected_hash in staged:
            if temporary is None:
                target.unlink(missing_ok=True)
            else:
                os.replace(temporary, target)
            replaced.append((target, original))

        for target, _temporary, _original, expected_hash in staged:
            if expected_hash is None:
                if target.exists():
                    raise ValueError(f"Post-write existence verification failed: {target}")
            elif not target.is_file() or hash_file(target) != expected_hash:
                raise ValueError(f"Post-write hash verification failed: {target}")
    except Exception as exc:
        restore_failures: list[str] = []
        for target, original in reversed(replaced):
            try:
                if original is None:
                    target.unlink(missing_ok=True)
                else:
                    atomic_write(target, original)
                if original is None:
                    if target.exists():
                        raise OSError("created file still exists")
                elif not target.is_file() or hash_file(target) != hash_bytes(original):
                    raise OSError("restored content hash mismatch")
            except OSError as restore_exc:
                restore_failures.append(f"{target}: {restore_exc}")
        if restore_failures:
            raise RuntimeError(
                f"Repair transaction failed ({exc}); automatic restoration also failed: "
                + "; ".join(restore_failures)
            ) from exc
        raise
    finally:
        for _target, temporary, _original, _expected_hash in staged:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
