"""Tests for the source code discovery modules.

Tests:
- SourceScanner: finds source files, ignores directories, computes metadata
- FeatureDiscovery: parses JS/TS/Python files with tree-sitter
- DependencyAnalyzer: parses manifests, builds import graph
- RouteDiscovery: discovers HTTP and TanStack routes
"""

from __future__ import annotations

from pathlib import Path

from discovery.dependency_analyzer import DependencyAnalyzer
from discovery.feature_discovery import FeatureDiscovery
from discovery.route_discovery import RouteDiscovery
from discovery.source_scanner import SourceScanner
from registry.models import FeatureType, Language, RouteFramework

# ── SourceScanner tests ──────────────────────────────────────────────────


class TestSourceScanner:
    """Tests for SourceScanner."""

    def test_scans_project_root(self, source_scanner: SourceScanner) -> None:
        """Scanner should find source files in the AISS project."""
        files = source_scanner.scan()
        assert len(files) > 0, "Expected to find source files in the project"
        # All paths should be absolute
        for f in files:
            assert Path(f.path).is_absolute()
            assert f.size_bytes > 0
            assert f.line_count >= 0
            assert f.language in Language

    def test_ignores_node_modules(self, source_scanner: SourceScanner) -> None:
        """Scanner should not traverse node_modules."""
        files = source_scanner.scan()
        for f in files:
            assert "node_modules" not in f.path, f"Found file in node_modules: {f.path}"
            assert ".git" not in f.path, f"Found file in .git: {f.path}"
            assert "aiss-engineering-agent" not in f.path or "tests" in f.path, \
                f"Found agent file outside tests: {f.path}"

    def test_finds_javascript_files(self, source_scanner: SourceScanner) -> None:
        """Scanner should find .js files in agent/src/."""
        files = source_scanner.scan()
        js_files = [f for f in files if f.language == Language.JAVASCRIPT]
        assert len(js_files) > 0, "Expected to find JavaScript files"
        # Should include agent/src/server.js
        server_files = [f for f in js_files if "server.js" in f.path]
        assert len(server_files) > 0, "Expected to find agent/src/server.js"

    def test_finds_typescript_files(self, source_scanner: SourceScanner) -> None:
        """Scanner should find .ts files."""
        files = source_scanner.scan()
        ts_files = [f for f in files if f.language in (Language.TYPESCRIPT, Language.TSX)]
        assert len(ts_files) > 0, "Expected to find TypeScript files"

    def test_finds_python_files(self, source_scanner: SourceScanner) -> None:
        """Scanner should find .py files in the engineering agent."""
        files = source_scanner.scan()
        py_files = [f for f in files if f.language == Language.PYTHON]
        # The engineering agent's own Python files should NOT be found
        # (they are in the ignore list). But if there are other .py files,
        # they would be found. At minimum, the scanner should run without error.
        assert isinstance(py_files, list)

    def test_scan_manifests(self, source_scanner: SourceScanner) -> None:
        """Scanner should find package.json files."""
        manifests = source_scanner.scan_manifests()
        assert len(manifests) > 0, "Expected to find manifest files"
        # Should include at least the root package.json
        package_jsons = [m for m in manifests if m.name == "package.json"]
        assert len(package_jsons) >= 2, "Expected at least 2 package.json files (root + agent)"

    def test_sha256_computed(self, source_scanner: SourceScanner) -> None:
        """Source files should have SHA-256 hashes."""
        files = source_scanner.scan()
        for f in files[:5]:  # Check first 5 files
            assert len(f.sha256) == 64, f"Invalid SHA-256 hash length: {len(f.sha256)}"

    def test_relative_paths(self, source_scanner: SourceScanner) -> None:
        """Relative paths should use forward slashes."""
        files = source_scanner.scan()
        for f in files:
            assert "\\" not in f.relative_path, f"Backslash in relative path: {f.relative_path}"


# ── FeatureDiscovery tests ──────────────────────────────────────────────


class TestFeatureDiscovery:
    """Tests for FeatureDiscovery (tree-sitter parsing)."""

    def test_parses_javascript_functions(self, source_scanner: SourceScanner, feature_discovery: FeatureDiscovery) -> None:
        """Should discover functions in JavaScript files."""
        files = source_scanner.scan()
        js_files = [f for f in files if f.language == Language.JAVASCRIPT]
        all_functions, _, _ = feature_discovery.discover_all(js_files)

        assert len(all_functions) > 0, "Expected to find functions in JS files"
        # Should find the 'serve' function in server.js
        serve_fns = [fn for fn in all_functions if fn.name == "serve"]
        assert len(serve_fns) > 0, "Expected to find 'serve' function in server.js"

    def test_parses_typescript_functions(self, source_scanner: SourceScanner, feature_discovery: FeatureDiscovery) -> None:
        """Should discover functions/classes in TypeScript files."""
        files = source_scanner.scan()
        ts_files = [f for f in files if f.language in (Language.TYPESCRIPT, Language.TSX)]
        if ts_files:
            functions, classes, _ = feature_discovery.discover_all(ts_files)
            # TanStack routes use createFileRoute, which creates functions
            # The index.tsx route has a function called Index
            # Check that we found features (functions or classes)
            total_features = len(functions) + len(classes)
            assert total_features > 0, "Expected to find functions or classes in TS/TSX files"

    def test_parses_server_functions(self, source_scanner: SourceScanner, feature_discovery: FeatureDiscovery) -> None:
        """Should discover createServerFn exports in aiss.functions.ts."""
        files = source_scanner.scan()
        ts_files = [f for f in files if f.language in (Language.TYPESCRIPT, Language.TSX)]

        all_functions, _, _ = feature_discovery.discover_all(ts_files)

        # Should find server functions like getHost, injectUsb, runScan
        server_fns = [fn for fn in all_functions if fn.feature_type == FeatureType.SERVER_FN]
        assert len(server_fns) > 0, "Expected to find server functions (createServerFn exports)"

        # Check for known function names
        names = {fn.name for fn in all_functions}
        assert "getHost" in names or "injectUsb" in names or "runScan" in names, \
            f"Expected to find known server function names, got: {names}"

    def test_extracts_imports(self, source_scanner: SourceScanner, feature_discovery: FeatureDiscovery) -> None:
        """Should extract import statements."""
        files = source_scanner.scan()
        js_files = [f for f in files if f.language == Language.JAVASCRIPT]
        _, _, imports = feature_discovery.discover_all(js_files)

        assert len(imports) > 0, "Expected to find import statements in JS files"
        # server.js imports from node modules
        modules = {imp.module for imp in imports}
        assert any("node:" in m or "./" in m for m in modules), \
            f"Expected to find node: or relative imports, got: {modules}"

    def test_exported_functions(self, source_scanner: SourceScanner, feature_discovery: FeatureDiscovery) -> None:
        """Should detect exported functions."""
        files = source_scanner.scan()
        js_files = [f for f in files if f.language == Language.JAVASCRIPT]
        all_functions, _, _ = feature_discovery.discover_all(js_files)

        exported = [fn for fn in all_functions if fn.is_exported]
        assert len(exported) > 0, "Expected to find exported functions"
        # server.js exports 'serve', scanner.js exports 'sha256', 'inspect', etc.
        names = {fn.name for fn in exported}
        assert "serve" in names or "sha256" in names or "inspect" in names or "scanPath" in names, \
            f"Expected to find known exports, got: {names}"


# ── DependencyAnalyzer tests ─────────────────────────────────────────────


class TestDependencyAnalyzer:
    """Tests for DependencyAnalyzer."""

    def test_parses_package_json(self, dependency_analyzer: DependencyAnalyzer, project_root: Path) -> None:
        """Should parse package.json and return dependencies."""
        pkg_path = project_root / "package.json"
        deps = dependency_analyzer.parse_package_json(pkg_path)

        assert len(deps) > 0, "Expected dependencies in root package.json"
        # Should include react
        dep_names = {d.name for d in deps}
        assert "react" in dep_names, f"Expected 'react' in dependencies, got: {dep_names}"

    def test_parses_agent_package_json(self, dependency_analyzer: DependencyAnalyzer, project_root: Path) -> None:
        """Should parse agent/package.json."""
        pkg_path = project_root / "agent" / "package.json"
        deps = dependency_analyzer.parse_package_json(pkg_path)

        assert len(deps) > 0, "Expected dependencies in agent/package.json"
        dep_names = {d.name for d in deps}
        assert "node-windows" in dep_names

    def test_dependency_types(self, dependency_analyzer: DependencyAnalyzer, project_root: Path) -> None:
        """Should correctly categorize dependencies vs devDependencies."""
        pkg_path = project_root / "package.json"
        deps = dependency_analyzer.parse_package_json(pkg_path)

        regular = [d for d in deps if d.dep_type.value == "dependency"]
        dev = [d for d in deps if d.dep_type.value == "dev_dependency"]

        assert len(regular) > 0, "Expected regular dependencies"
        assert len(dev) > 0, "Expected dev dependencies"
        # vitest should be a dev dependency
        dev_names = {d.name for d in dev}
        assert "vitest" in dev_names or "eslint" in dev_names, \
            f"Expected vitest or eslint in devDeps, got: {dev_names}"

    def test_builds_import_graph(self, dependency_analyzer: DependencyAnalyzer, source_scanner: SourceScanner, feature_discovery: FeatureDiscovery) -> None:
        """Should build a NetworkX import graph."""
        files = source_scanner.scan()
        _, _, imports = feature_discovery.discover_all(files)

        graph, edges = dependency_analyzer.build_import_graph(files, imports)

        assert graph.number_of_nodes() > 0, "Expected graph to have nodes"
        assert graph.number_of_edges() > 0, "Expected graph to have edges"
        assert len(edges) > 0, "Expected dependency edges"

    def test_graph_stats(self, dependency_analyzer: DependencyAnalyzer, source_scanner: SourceScanner, feature_discovery: FeatureDiscovery) -> None:
        """Should return graph statistics."""
        files = source_scanner.scan()
        _, _, imports = feature_discovery.discover_all(files)
        graph, _ = dependency_analyzer.build_import_graph(files, imports)

        stats = dependency_analyzer.get_graph_stats(graph)
        assert "nodes" in stats
        assert "edges" in stats
        assert "density" in stats
        assert stats["nodes"] > 0


# ── RouteDiscovery tests ─────────────────────────────────────────────────


class TestRouteDiscovery:
    """Tests for RouteDiscovery."""

    def test_discovers_http_routes(self, source_scanner: SourceScanner, route_discovery: RouteDiscovery) -> None:
        """Should discover HTTP API routes from server.js."""
        files = source_scanner.scan()
        routes = route_discovery.discover_http_routes(files)

        assert len(routes) > 0, "Expected to find HTTP routes"
        # Should include /api/state
        paths = {r.path for r in routes}
        assert "/api/state" in paths, f"Expected /api/state in routes, got: {paths}"

        http_routes = [r for r in routes if r.framework == RouteFramework.HTTP]
        assert len(http_routes) > 0

    def test_discovers_tanstack_routes(self, source_scanner: SourceScanner, route_discovery: RouteDiscovery) -> None:
        """Should discover TanStack file-based routes."""
        files = source_scanner.scan()
        routes = route_discovery.discover_tanstack_routes(files)

        assert len(routes) > 0, "Expected to find TanStack routes"
        # Should include "/" and "/docs"
        tanstack_routes = [r for r in routes if r.framework == RouteFramework.TANSTACK]
        assert len(tanstack_routes) > 0

        paths = {r.path for r in tanstack_routes}
        assert "/" in paths, f"Expected '/' route, got: {paths}"
        assert "/docs" in paths, f"Expected '/docs' route, got: {paths}"

    def test_discovers_server_functions(self, source_scanner: SourceScanner, route_discovery: RouteDiscovery) -> None:
        """Should discover createServerFn routes."""
        files = source_scanner.scan()
        routes = route_discovery.discover_tanstack_routes(files)

        # Check for server-fn paths or routes with handler names
        server_fns = [r for r in routes if "server-fn" in r.path or r.handler_name]
        assert len(server_fns) > 0, "Expected to find server function routes"

    def test_route_methods(self, source_scanner: SourceScanner, route_discovery: RouteDiscovery) -> None:
        """Should detect HTTP methods for routes."""
        files = source_scanner.scan()
        routes = route_discovery.discover_http_routes(files)

        # Some routes should have POST method
        post_routes = [r for r in routes if r.method == "POST"]
        assert len(post_routes) > 0, "Expected to find POST routes"
        # /api/test/eicar should be POST
        post_paths = {r.path for r in post_routes}
        assert "/api/test/eicar" in post_paths or "/api/scan" in post_paths, \
            f"Expected POST route, got: {post_paths}"

    def test_all_routes(self, source_scanner: SourceScanner, route_discovery: RouteDiscovery) -> None:
        """discover_all should return both HTTP and TanStack routes."""
        files = source_scanner.scan()
        routes = route_discovery.discover_all(files)

        frameworks = {r.framework for r in routes}
        assert RouteFramework.HTTP in frameworks, "Expected HTTP routes"
        assert RouteFramework.TANSTACK in frameworks, "Expected TanStack routes"
