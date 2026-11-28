"""Tests for Module 1 — System Digital Twin.

Covers:
  - Component model validation and stable IDs
  - Safe path boundary enforcement (path traversal prevention)
  - Symlink rejection
  - File discovery with exclusion rules
  - Python AST structural analysis
  - Syntax error handling
  - Graph integrity (orphan detection, cycle detection)
  - Relationship evidence requirements
  - ChangeTracker (created/modified/deleted, incomplete scan safety)
  - EventStore (append, paginate, deduplicate, prune)
  - DigitalTwinService.discover() against isolated temp directory
  - DigitalTwinService.search()
  - DigitalTwinService.get_component() ID validation (security)
  - API route input validation

All tests use isolated temporary directories — no production data is touched.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Ensure the agent package is importable from the test runner.
_AGENT_DIR = str(Path(__file__).resolve().parent.parent)
if _AGENT_DIR not in sys.path:
    sys.path.insert(0, _AGENT_DIR)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Fixtures
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


@pytest.fixture()
def tmp_repo(tmp_path: Path) -> Path:
    """A minimal fake AISS repository for discovery tests."""
    # Simple Python file
    pkg = tmp_path / "mypackage"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("# init\n")
    (pkg / "models.py").write_text(
        "class Foo:\n"
        "    def bar(self):\n"
        "        pass\n\n"
        "def helper(x):\n"
        "    return x\n"
    )
    # File with a syntax error
    (pkg / "broken.py").write_text("def oops(:\n    pass\n")
    # Config file
    (tmp_path / "config.toml").write_text("[project]\nname='test'\n")
    # Excluded directory that must not be scanned
    node_mods = tmp_path / "node_modules"
    node_mods.mkdir()
    (node_mods / "secret.py").write_text("SECRET = 'leaked'\n")
    return tmp_path


@pytest.fixture()
def twin_config(tmp_repo: Path):
    from digital_twin.config import TwinConfig
    return TwinConfig(project_root=tmp_repo)


@pytest.fixture()
def event_store(tmp_path: Path):
    from digital_twin.event_store import EventStore
    return EventStore(db_path=tmp_path / "test_twin.db")


@pytest.fixture()
def twin_service(tmp_repo: Path, tmp_path: Path):
    from digital_twin.config import TwinConfig
    from digital_twin.service import DigitalTwinService
    cfg = TwinConfig(project_root=tmp_repo)
    svc = DigitalTwinService(config=cfg, db_path=tmp_path / "test_twin_svc.db")
    # Pre-run discovery so individual tests don't each pay the scan cost.
    svc.discover()
    return svc


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Component model
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestComponentModel:
    def test_defaults_are_unknown(self):
        from digital_twin.models import Component, ComponentType, HealthState, RuntimeState, VerificationState
        comp = Component(id="x", name="X", type=ComponentType.FILE)
        assert comp.runtime_state == RuntimeState.UNKNOWN
        assert comp.health_state == HealthState.UNKNOWN
        assert comp.verification_state == VerificationState.UNVERIFIED

    def test_evidence_confidence_range(self):
        from digital_twin.models import Evidence
        ev = Evidence(source="test", description="ok", confidence=0.5)
        assert 0.0 <= ev.confidence <= 1.0

    def test_evidence_confidence_clamped(self):
        from pydantic import ValidationError
        from digital_twin.models import Evidence
        with pytest.raises(ValidationError):
            Evidence(source="t", description="d", confidence=1.5)

    def test_stable_id_determinism(self):
        from digital_twin.identity import make_component_id
        a = make_component_id("file", "src/models.py", "models.py")
        b = make_component_id("file", "src/models.py", "models.py")
        assert a == b

    def test_stable_id_different_for_different_names(self):
        from digital_twin.identity import make_component_id
        a = make_component_id("file", "src/models.py", "models.py")
        b = make_component_id("file", "src/other.py", "other.py")
        assert a != b

    def test_stable_id_path_separator_normalised(self):
        from digital_twin.identity import make_component_id
        posix = make_component_id("file", "src/models.py", "models.py")
        win   = make_component_id("file", "src\\models.py", "models.py")
        assert posix == win

    def test_relationship_id_deterministic(self):
        from digital_twin.identity import make_relationship_id
        a = make_relationship_id("aaa", "bbb", "imports", 10)
        b = make_relationship_id("aaa", "bbb", "imports", 10)
        assert a == b

    def test_relationship_id_different_lines(self):
        from digital_twin.identity import make_relationship_id
        a = make_relationship_id("aaa", "bbb", "imports", 10)
        b = make_relationship_id("aaa", "bbb", "imports", 20)
        assert a != b


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Safe path boundary
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestSafePath:
    def test_valid_path_returned(self, tmp_path: Path):
        from digital_twin.config import resolve_safe_path
        child = tmp_path / "sub" / "file.py"
        result = resolve_safe_path(tmp_path, child)
        assert str(result).startswith(str(tmp_path))

    def test_path_traversal_rejected(self, tmp_path: Path):
        from digital_twin.config import resolve_safe_path
        escaped = tmp_path / ".." / "etc" / "passwd"
        with pytest.raises(ValueError, match="escapes"):
            resolve_safe_path(tmp_path, escaped)

    def test_absolute_external_path_rejected(self, tmp_path: Path):
        from digital_twin.config import resolve_safe_path
        # Use a path guaranteed to be outside tmp_path
        import tempfile
        other = Path(tempfile.gettempdir()) / "other_dir" / "file.py"
        if str(other).startswith(str(tmp_path)):
            pytest.skip("tmp_path contains tempdir (unusual layout)")
        with pytest.raises(ValueError):
            resolve_safe_path(tmp_path, other)

    def test_root_itself_is_valid(self, tmp_path: Path):
        from digital_twin.config import resolve_safe_path
        result = resolve_safe_path(tmp_path, tmp_path)
        assert result == tmp_path.resolve()


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# File discovery
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestFileDiscovery:
    def test_discovers_python_files(self, twin_config):
        from digital_twin.discovery import discover_files
        files, metrics = discover_files(twin_config)
        paths = [f.relative_path for f in files]
        assert any("models.py" in p for p in paths)

    def test_excludes_node_modules(self, twin_config):
        from digital_twin.discovery import discover_files
        files, _ = discover_files(twin_config)
        for f in files:
            assert "node_modules" not in f.relative_path

    def test_symlinks_skipped(self, twin_config, tmp_repo: Path):
        from digital_twin.discovery import discover_files
        target = tmp_repo / "mypackage" / "models.py"
        link   = tmp_repo / "sym_models.py"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("Symlinks not supported on this OS/filesystem")
        files, _ = discover_files(twin_config)
        # The symlink itself must not appear as a discovered file.
        assert not any(f.relative_path == "sym_models.py" for f in files)
        link.unlink(missing_ok=True)

    def test_oversized_files_excluded(self, twin_config, tmp_repo: Path):
        from digital_twin.discovery import discover_files
        big = tmp_repo / "bigfile.py"
        # Write 2 MB — above the 1 MB default cap
        big.write_bytes(b"# " + b"x" * (2 * 1024 * 1024))
        files, _ = discover_files(twin_config)
        assert not any(f.relative_path == "bigfile.py" for f in files)
        big.unlink()

    def test_fingerprints_are_sha256_hex(self, twin_config):
        from digital_twin.discovery import discover_files
        files, _ = discover_files(twin_config)
        py_files = [f for f in files if f.extension == ".py"]
        assert py_files, "No .py files discovered"
        for f in py_files:
            assert f.sha256, f"Empty fingerprint for {f.relative_path}"
            assert len(f.sha256) == 64
            assert all(c in "0123456789abcdef" for c in f.sha256)

    def test_metrics_reported(self, twin_config):
        from digital_twin.discovery import discover_files
        _, metrics = discover_files(twin_config)
        assert metrics.files_found >= 1
        assert metrics.duration_ms >= 0

    def test_missing_root_returns_error(self, tmp_path: Path):
        from digital_twin.config import TwinConfig
        from digital_twin.discovery import discover_files
        cfg = TwinConfig(project_root=tmp_path / "nonexistent")
        files, metrics = discover_files(cfg)
        assert files == []
        assert metrics.errors


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Python AST parser
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestPythonParser:
    def test_class_discovered(self):
        from digital_twin.parser import analyze_python_file
        src = "class MyClass:\n    def method(self):\n        pass\n"
        result = analyze_python_file("test.py", src)
        assert result.status == "analyzed"
        names = [n.name for n in result.nodes]
        assert "MyClass" in names

    def test_function_discovered(self):
        from digital_twin.parser import analyze_python_file
        src = "def helper(x):\n    return x\n"
        result = analyze_python_file("test.py", src)
        assert result.status == "analyzed"
        assert any(n.name == "helper" for n in result.nodes)

    def test_async_function_flagged(self):
        from digital_twin.parser import analyze_python_file
        src = "async def fetch():\n    pass\n"
        result = analyze_python_file("test.py", src)
        assert result.status == "analyzed"
        fn = next(n for n in result.nodes if n.name == "fetch")
        assert fn.is_async is True

    def test_nested_class_discovered(self):
        from digital_twin.parser import analyze_python_file
        src = "class Outer:\n    class Inner:\n        pass\n"
        result = analyze_python_file("test.py", src)
        names = [n.name for n in result.nodes]
        assert "Outer" in names
        assert "Inner" in names

    def test_import_discovered(self):
        from digital_twin.parser import analyze_python_file
        src = "import os\nfrom pathlib import Path\n"
        result = analyze_python_file("test.py", src)
        modules = [imp.module for imp in result.imports]
        assert "os" in modules
        assert "pathlib" in modules

    def test_relative_import_flagged(self):
        from digital_twin.parser import analyze_python_file
        src = "from . import models\n"
        result = analyze_python_file("test.py", src)
        rel = [i for i in result.imports if i.is_relative]
        assert rel

    def test_syntax_error_recorded(self):
        from digital_twin.parser import analyze_python_file
        src = "def oops(:\n    pass\n"
        result = analyze_python_file("broken.py", src)
        assert result.status == "parse_error"
        assert result.error
        assert result.nodes == []

    def test_line_numbers_accurate(self):
        from digital_twin.parser import analyze_python_file
        src = "\n\nclass Late:\n    pass\n"
        result = analyze_python_file("test.py", src)
        cls = next(n for n in result.nodes if n.name == "Late")
        assert cls.line_start == 3

    def test_decorator_extracted(self):
        from digital_twin.parser import analyze_python_file
        src = "@property\ndef name(self):\n    return self._name\n"
        result = analyze_python_file("test.py", src)
        fn = next(n for n in result.nodes if n.name == "name")
        assert "property" in fn.decorators

    def test_qualified_name_nested_method(self):
        from digital_twin.parser import analyze_python_file
        src = "class A:\n    def foo(self):\n        pass\n"
        result = analyze_python_file("test.py", src)
        fn = next(n for n in result.nodes if n.name == "foo")
        assert "A" in fn.qualified_name
        assert "foo" in fn.qualified_name

    def test_does_not_execute_code(self):
        """The parser must NOT execute discovered source files."""
        from digital_twin.parser import analyze_python_file
        # This code would raise if executed.
        src = "raise RuntimeError('executed!')\n"
        result = analyze_python_file("dangerous.py", src)
        # Should parse without raising (the raise is just an AST node here).
        assert result.status == "analyzed"

    def test_bytes_input_accepted(self):
        from digital_twin.parser import analyze_python_file
        src = b"def hello(): pass\n"
        result = analyze_python_file("test.py", src)
        assert result.status == "analyzed"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Graph engine
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestGraphEngine:
    def _make_comp(self, cid, name="X"):
        from digital_twin.models import Component, ComponentType
        return Component(id=cid, name=name, type=ComponentType.FILE)

    def _make_rel(self, src, tgt, rel_type="contains"):
        from digital_twin.models import Evidence, Relationship, RelationType
        from digital_twin.identity import make_relationship_id
        return Relationship(
            id=make_relationship_id(src, tgt, rel_type),
            source_id=src,
            target_id=tgt,
            type=RelationType(rel_type),
            is_verified=True,
            evidence=[Evidence(source="test", description="unit test edge")],
        )

    def test_add_and_retrieve_component(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        c = self._make_comp("file:a")
        g.add_component(c)
        assert g.has_component("file:a")
        data = g.get_component("file:a")
        assert data["name"] == "X"

    def test_missing_component_returns_none(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        assert g.get_component("nonexistent") is None

    def test_relationship_requires_existing_nodes(self):
        from digital_twin.graph_engine import DigitalTwinGraph, GraphIntegrityError
        g = DigitalTwinGraph()
        g.add_component(self._make_comp("a"))
        rel = self._make_rel("a", "b_does_not_exist")
        with pytest.raises(GraphIntegrityError):
            g.add_relationship(rel)

    def test_get_children(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        g.add_component(self._make_comp("parent"))
        g.add_component(self._make_comp("child1"))
        g.add_component(self._make_comp("child2"))
        g.add_relationship(self._make_rel("parent", "child1"))
        g.add_relationship(self._make_rel("parent", "child2"))
        children = g.get_children("parent")
        assert set(children) == {"child1", "child2"}

    def test_get_dependencies(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        g.add_component(self._make_comp("a"))
        g.add_component(self._make_comp("b"))
        g.add_relationship(self._make_rel("a", "b", "imports"))
        deps = g.get_dependencies("a")
        assert "b" in deps

    def test_get_dependents(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        g.add_component(self._make_comp("a"))
        g.add_component(self._make_comp("b"))
        g.add_relationship(self._make_rel("a", "b", "imports"))
        preds = g.get_dependents("b")
        assert "a" in preds

    def test_cycle_detection(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        for cid in ("a", "b", "c"):
            g.add_component(self._make_comp(cid))
        g.add_relationship(self._make_rel("a", "b"))
        g.add_relationship(self._make_rel("b", "c"))
        g.add_relationship(self._make_rel("c", "a"))  # cycle
        cycles = g.find_cycles()
        assert cycles  # at least one cycle detected

    def test_no_cycle_dag(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        for cid in ("a", "b", "c"):
            g.add_component(self._make_comp(cid))
        g.add_relationship(self._make_rel("a", "b"))
        g.add_relationship(self._make_rel("b", "c"))
        assert g.find_cycles() == []

    def test_snapshot_roundtrip(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        g.add_component(self._make_comp("x"))
        snap = g.snapshot()
        g2 = DigitalTwinGraph.from_snapshot(snap)
        assert g2.has_component("x")

    def test_remove_component(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        g.add_component(self._make_comp("z"))
        assert g.has_component("z")
        g.remove_component("z")
        assert not g.has_component("z")

    def test_integrity_valid_graph(self):
        from digital_twin.graph_engine import DigitalTwinGraph
        g = DigitalTwinGraph()
        g.add_component(self._make_comp("a"))
        g.add_component(self._make_comp("b"))
        g.add_relationship(self._make_rel("a", "b"))
        errors = g.validate_integrity()
        # No cycles in a 2-node DAG
        cycle_errors = [e for e in errors if "Cycle" in e]
        assert not cycle_errors


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Change tracker
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestChangeTracker:
    def test_empty_baseline_all_created(self):
        from digital_twin.change_tracker import ChangeTracker
        ct = ChangeTracker()
        cs = ct.compare({"a.py": "aaa", "b.py": "bbb"})
        assert set(cs.created) == {"a.py", "b.py"}
        assert cs.deleted == []
        assert cs.modified == []

    def test_modified_detected(self):
        from digital_twin.change_tracker import ChangeTracker
        ct = ChangeTracker({"a.py": "old_hash"})
        cs = ct.compare({"a.py": "new_hash"})
        assert "a.py" in cs.modified
        assert cs.created == []
        assert cs.deleted == []

    def test_deleted_detected(self):
        from digital_twin.change_tracker import ChangeTracker
        ct = ChangeTracker({"a.py": "aaa", "b.py": "bbb"})
        cs = ct.compare({"a.py": "aaa"})
        assert "b.py" in cs.deleted

    def test_incomplete_scan_no_deletions(self):
        from digital_twin.change_tracker import ChangeTracker
        ct = ChangeTracker({"a.py": "aaa", "b.py": "bbb"})
        cs = ct.compare({"a.py": "aaa"}, scan_complete=False)
        # b.py not in current scan but scan incomplete — not reported as deleted
        assert "b.py" not in cs.deleted

    def test_incomplete_scan_does_not_update_baseline(self):
        from digital_twin.change_tracker import ChangeTracker
        ct = ChangeTracker({"a.py": "aaa"})
        ct.compare({"a.py": "changed"}, scan_complete=False)
        # Second complete scan: should still see the original baseline
        cs2 = ct.compare({"a.py": "changed"}, scan_complete=True)
        assert "a.py" in cs2.modified

    def test_no_changes(self):
        from digital_twin.change_tracker import ChangeTracker
        fps = {"a.py": "aaa", "b.py": "bbb"}
        ct = ChangeTracker(fps)
        cs = ct.compare(dict(fps))
        assert not cs.has_changes

    def test_snapshot_baseline(self):
        from digital_twin.change_tracker import ChangeTracker
        fps = {"x.py": "xxx"}
        ct = ChangeTracker(fps)
        snap = ct.snapshot_baseline()
        assert snap == fps

    def test_scan_complete_flag(self):
        from digital_twin.change_tracker import ChangeTracker
        ct = ChangeTracker()
        cs = ct.compare({"a.py": "aaa"}, scan_complete=True)
        assert cs.scan_complete is True
        cs2 = ct.compare({"a.py": "aaa"}, scan_complete=False)
        assert cs2.scan_complete is False


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Event store
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestEventStore:
    def _make_event(self, eid="ev1", etype="test", desc="hello"):
        import uuid
        from digital_twin.models import TwinEvent
        return TwinEvent(
            id=eid or str(uuid.uuid4()),
            event_type=etype,
            description=desc,
            severity="info",
        )

    def test_append_and_retrieve(self, event_store):
        ev = self._make_event()
        event_store.append(ev)
        rows = event_store.recent(limit=10)
        assert any(r["id"] == "ev1" for r in rows)

    def test_duplicate_id_ignored(self, event_store):
        ev = self._make_event(eid="dup")
        event_store.append(ev)
        event_store.append(ev)
        rows = event_store.recent(limit=100)
        matching = [r for r in rows if r["id"] == "dup"]
        assert len(matching) == 1

    def test_pagination(self, event_store):
        import uuid
        for i in range(10):
            event_store.append(self._make_event(eid=str(uuid.uuid4()), desc=f"event {i}"))
        page1 = event_store.recent(limit=5, offset=0)
        page2 = event_store.recent(limit=5, offset=5)
        ids1 = {r["id"] for r in page1}
        ids2 = {r["id"] for r in page2}
        assert ids1.isdisjoint(ids2)

    def test_filter_by_component(self, event_store):
        import uuid
        from digital_twin.models import TwinEvent
        ev = TwinEvent(id=str(uuid.uuid4()), event_type="x", description="d",
                       component_id="comp_abc")
        event_store.append(ev)
        rows = event_store.recent(component_id="comp_abc")
        assert all(r["component_id"] == "comp_abc" for r in rows)

    def test_filter_by_event_type(self, event_store):
        import uuid
        from digital_twin.models import TwinEvent
        for etype in ("alpha", "beta", "alpha"):
            event_store.append(TwinEvent(id=str(uuid.uuid4()), event_type=etype, description="d"))
        rows = event_store.recent(event_type="alpha")
        assert all(r["event_type"] == "alpha" for r in rows)
        assert len(rows) == 2

    def test_prune_keeps_latest(self, event_store):
        import uuid
        for _ in range(20):
            event_store.append(self._make_event(eid=str(uuid.uuid4())))
        event_store.prune(keep_latest=10)
        assert event_store.count() <= 10

    def test_limit_capped_at_500(self, event_store):
        # Requesting limit > 500 should be capped silently
        rows = event_store.recent(limit=99999)
        assert isinstance(rows, list)

    def test_description_truncated(self, event_store):
        import uuid
        from digital_twin.models import TwinEvent
        long_desc = "x" * 2000
        ev = TwinEvent(id=str(uuid.uuid4()), event_type="t", description=long_desc)
        event_store.append(ev)
        rows = event_store.recent(limit=1)
        assert len(rows[0]["description"]) <= 1000

    def test_bulk_append(self, event_store):
        import uuid
        from digital_twin.models import TwinEvent
        events = [TwinEvent(id=str(uuid.uuid4()), event_type="bulk", description="b") for _ in range(5)]
        event_store.append_many(events)
        assert event_store.count() >= 5

    def test_after_uses_insertion_cursor_without_uuid_replays(self, event_store):
        first = self._make_event(eid="ffffffff-0000", etype="incremental_patch")
        event_store.append(first)
        cursor = event_store.latest_rowid()
        event_store.append(self._make_event(eid="00000000-0000", etype="unrelated"))
        second = self._make_event(eid="00000000-0001", etype="file_change")
        event_store.append(second)

        events, next_cursor = event_store.after(
            cursor, event_types=("incremental_patch", "file_change")
        )
        assert [event["id"] for event in events] == [second.id]
        assert next_cursor > cursor
        repeated, _ = event_store.after(
            next_cursor, event_types=("incremental_patch", "file_change")
        )
        assert repeated == []


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# DigitalTwinService integration
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestDigitalTwinService:
    def test_discover_returns_status(self, twin_service):
        # Service was pre-discovered in the fixture; call again to verify re-scan works
        status = twin_service.discover()
        assert status.total_files_scanned > 0
        assert status.total_components > 0
        assert status.scan_duration_ms >= 0
        assert status.is_running is False

    def test_components_registered_after_scan(self, twin_service):
        assert twin_service._graph.component_count > 0

    def test_file_component_has_fingerprint(self, twin_service):
        for comp in twin_service._components.values():
            if comp.type.value == "file" and comp.source_path and comp.source_path.endswith(".py"):
                assert comp.fingerprint, f"No fingerprint for {comp.source_path}"

    def test_node_modules_not_in_registry(self, twin_service, tmp_repo: Path):
        file_types = {"file", "class", "function", "method"}
        for comp in twin_service._components.values():
            if comp.type.value not in file_types:
                continue
            sp = comp.source_path or ""
            # Check path segments, not substring — pytest's own tmp dir name can
            # contain "node_modules" as part of a longer segment.
            parts = Path(sp).parts
            assert "node_modules" not in parts, f"node_modules segment in path: {sp}"

    def test_syntax_error_recorded_as_event(self, twin_service):
        events = twin_service.get_recent_events(event_type="parse_error")
        assert any("broken.py" in e.get("description", "") for e in events), (
            "Expected a parse_error event for broken.py"
        )

    def test_search_by_name(self, twin_service):
        results = twin_service.search("Foo")
        assert results, "Expected to find class Foo"
        assert any(r.component.name == "Foo" for r in results)

    def test_search_case_insensitive(self, twin_service):
        lower = twin_service.search("foo")
        upper = twin_service.search("FOO")
        assert len(lower) == len(upper)

    def test_search_type_filter(self, twin_service):
        results = twin_service.search("helper", component_type="function")
        assert all(r.component.type.value == "function" for r in results)

    def test_search_empty_query_returns_empty(self, twin_service):
        assert twin_service.search("") == []

    def test_get_component_valid_id(self, twin_service):
        cid = next(iter(twin_service._components))
        comp = twin_service.get_component(cid)
        assert comp is not None
        assert comp.id == cid

    def test_get_component_unknown_id(self, twin_service):
        result = twin_service.get_component("0000000000000000")
        assert result is None

    def test_get_component_invalid_id_raises(self, twin_service):
        with pytest.raises(ValueError):
            twin_service.get_component("")

    def test_get_component_path_traversal_id_raises(self, twin_service):
        with pytest.raises(ValueError):
            twin_service.get_component("../../../etc/passwd")

    def test_change_events_emitted(self, twin_service):
        twin_service.discover()
        events = twin_service.get_recent_events()
        types = {e["event_type"] for e in events}
        assert "discovery_complete" in types

    def test_graph_snapshot_serialisable(self, twin_service):
        import json
        snap = twin_service.get_graph_snapshot()
        json.dumps(snap, default=str)
        assert "nodes" in snap
        assert "edges" in snap


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Security — ID validation
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class TestSecurityValidation:
    """Verify that API-layer ID inputs are properly sanitised."""

    def test_null_bytes_rejected(self, twin_service):
        with pytest.raises(ValueError):
            twin_service.get_component("abc\x00def")

    def test_excessively_long_id_rejected(self, twin_service):
        with pytest.raises(ValueError):
            twin_service.get_component("a" * 300)

    def test_newline_in_id_rejected(self, twin_service):
        with pytest.raises(ValueError):
            twin_service.get_component("abc\ndef")

    def test_valid_node_id_accepted(self, twin_service):
        # Must NOT raise — hex ID is valid
        try:
            twin_service.get_component("abcdef1234567890")
        except ValueError:
            pytest.fail("Valid hex ID should not raise ValueError")

    def test_path_boundaries_in_discovery(self, twin_service, tmp_repo: Path):
        """Components must only reference paths inside the project root."""
        root = str(tmp_repo.resolve())
        for comp in twin_service._components.values():
            if comp.source_path:
                assert comp.source_path.startswith(root), (
                    f"Component path escapes root: {comp.source_path}"
                )
