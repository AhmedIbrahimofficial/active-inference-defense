"""Tests for the persistent feature registry.

Tests:
- Database initialization
- Saving a complete scan inventory
- Retrieving saved data
- Multiple scan runs
"""

from __future__ import annotations

from registry.models import (
    ClassDef,
    DependencyEdge,
    DependencyNode,
    DependencyType,
    FeatureInventory,
    FeatureType,
    FunctionDef,
    ImportDef,
    Language,
    RouteDef,
    RouteFramework,
    SourceFile,
    TestFileDef,
    TestFramework,
)


class TestFeatureRegistry:
    """Tests for the FeatureRegistry SQLite store."""

    def _make_inventory(self) -> FeatureInventory:
        """Create a minimal inventory for testing."""
        return FeatureInventory(
            source_files=[
                SourceFile(
                    path="/test/file.ts",
                    relative_path="file.ts",
                    language=Language.TYPESCRIPT,
                    size_bytes=100,
                    line_count=5,
                    sha256="abc123",
                ),
            ],
            functions=[
                FunctionDef(
                    name="testFunc",
                    file_path="/test/file.ts",
                    language=Language.TYPESCRIPT,
                    feature_type=FeatureType.FUNCTION,
                    start_line=1,
                    end_line=5,
                    parameters=["x"],
                    is_exported=True,
                ),
            ],
            classes=[
                ClassDef(
                    name="TestClass",
                    file_path="/test/file.ts",
                    language=Language.TYPESCRIPT,
                    start_line=1,
                    end_line=10,
                    methods=["method1"],
                    is_exported=True,
                ),
            ],
            imports=[
                ImportDef(
                    source_file="/test/file.ts",
                    module="react",
                    imported_names=["useState"],
                    import_type="import",
                    line=1,
                ),
            ],
            routes=[
                RouteDef(
                    path="/api/test",
                    method="GET",
                    file_path="/test/file.ts",
                    line=5,
                    handler_name="handler",
                    framework=RouteFramework.HTTP,
                ),
            ],
            test_files=[
                TestFileDef(
                    path="/test/file.test.ts",
                    relative_path="file.test.ts",
                    language=Language.TYPESCRIPT,
                    framework=TestFramework.VITEST,
                    test_names=["should pass"],
                    line_count=10,
                ),
            ],
            dependencies=[
                DependencyNode(
                    name="react",
                    version="19.0.0",
                    dep_type=DependencyType.DEPENDENCY,
                    manifest_file="/test/package.json",
                ),
            ],
            dependency_edges=[
                DependencyEdge(
                    source_file="/test/file.ts",
                    target_module="react",
                    line=1,
                ),
            ],
            scan_duration_ms=100,
        )

    def test_init_creates_tables(self, feature_registry) -> None:
        """Registry should create tables on init."""
        # If we can get the latest scan ID without error, tables exist
        assert feature_registry.get_latest_scan_id() is None

    def test_save_and_retrieve(self, feature_registry) -> None:
        """Should save an inventory and retrieve its data."""
        inventory = self._make_inventory()
        scan_id = feature_registry.save_scan(inventory)
        assert scan_id > 0

        # Verify summary
        summary = feature_registry.get_scan_summary(scan_id)
        assert summary["source_file_count"] == 1
        assert summary["function_count"] == 1
        assert summary["class_count"] == 1
        assert summary["route_count"] == 1
        assert summary["test_file_count"] == 1
        assert summary["dependency_count"] == 1

    def test_retrieve_source_files(self, feature_registry) -> None:
        """Should retrieve saved source files."""
        inventory = self._make_inventory()
        scan_id = feature_registry.save_scan(inventory)

        files = feature_registry.get_source_files(scan_id)
        assert len(files) == 1
        assert files[0]["relative_path"] == "file.ts"
        assert files[0]["language"] == "typescript"

    def test_retrieve_functions(self, feature_registry) -> None:
        """Should retrieve saved functions."""
        inventory = self._make_inventory()
        scan_id = feature_registry.save_scan(inventory)

        functions = feature_registry.get_functions(scan_id)
        assert len(functions) == 1
        assert functions[0]["name"] == "testFunc"
        assert functions[0]["is_exported"] == 1

    def test_retrieve_routes(self, feature_registry) -> None:
        """Should retrieve saved routes."""
        inventory = self._make_inventory()
        scan_id = feature_registry.save_scan(inventory)

        routes = feature_registry.get_routes(scan_id)
        assert len(routes) == 1
        assert routes[0]["path"] == "/api/test"
        assert routes[0]["method"] == "GET"

    def test_retrieve_test_files(self, feature_registry) -> None:
        """Should retrieve saved test files."""
        inventory = self._make_inventory()
        scan_id = feature_registry.save_scan(inventory)

        tests = feature_registry.get_test_files(scan_id)
        assert len(tests) == 1
        assert tests[0]["framework"] == "vitest"

    def test_retrieve_dependencies(self, feature_registry) -> None:
        """Should retrieve saved dependencies."""
        inventory = self._make_inventory()
        scan_id = feature_registry.save_scan(inventory)

        deps = feature_registry.get_dependencies(scan_id)
        assert len(deps) == 1
        assert deps[0]["name"] == "react"
        assert deps[0]["dep_type"] == "dependency"

    def test_multiple_scans(self, feature_registry) -> None:
        """Should handle multiple scan runs."""
        # First scan
        inv1 = self._make_inventory()
        id1 = feature_registry.save_scan(inv1)

        # Second scan
        inv2 = self._make_inventory()
        inv2.scan_duration_ms = 200
        id2 = feature_registry.save_scan(inv2)

        assert id1 != id2
        assert id2 > id1

        scan_ids = feature_registry.get_all_scan_ids()
        assert len(scan_ids) == 2
        assert scan_ids[0] == id2  # newest first

    def test_latest_scan_id(self, feature_registry) -> None:
        """Should return the most recent scan ID."""
        inv = self._make_inventory()
        id1 = feature_registry.save_scan(inv)
        assert feature_registry.get_latest_scan_id() == id1

        id2 = feature_registry.save_scan(inv)
        assert feature_registry.get_latest_scan_id() == id2
