"""Engineering health reporter.

Generates a comprehensive health report from a FeatureInventory, including
source file counts, function/class counts, route breakdown, test coverage
metrics (distinguishing discovery ratio from actual coverage), dependency
graph statistics with detailed cycle analysis, isolated file classification,
and any detected issues.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import networkx as nx

from config import config
from registry.models import (
    CoverageData,
    CycleDetail,
    FeatureInventory,
    HealthReport,
    IsolatedFileDetail,
    TestSuiteClassification,
)


class HealthReporter:
    """Generates engineering health reports from discovery results."""

    def __init__(self) -> None:
        self.cfg = config

    # ── Entry point detection ────────────────────────────────────────────

    ENTRY_POINT_NAMES = frozenset(
        {
            "main.py",
            "main.ts",
            "main.js",
            "server.js",
            "server.ts",
            "start.ts",
            "start.js",
            "electron.js",
            "index.ts",
            "index.js",
            "index.tsx",
            "app.tsx",
            "app.ts",
            "app.js",
            "bin.ts",
            "bin.js",
        }
    )

    # ── Cycle analysis ──────────────────────────────────────────────────

    def _is_type_only_import(self, file_path: str, target_file: str, imports: list) -> bool:
        """Check if an import is type-only (import type {...}).

        Reads the source file and checks all lines that contain the target
        module name for the 'import type' keyword.
        """
        target_name = Path(target_file).stem  # e.g. "router"
        try:
            with open(file_path, encoding="utf-8") as f:
                lines = f.readlines()
        except (OSError, UnicodeDecodeError):
            return False

        for line in lines:
            stripped = line.strip()
            # Line must mention the target module AND be a type import
            if target_name in stripped and "import type" in stripped:
                return True

        return False

    def _analyze_cycles(
        self, graph: nx.DiGraph, imports: list
    ) -> list[CycleDetail]:
        """Analyze circular dependencies in detail.

        For each cycle, identifies:
        - The exact files involved
        - The import statements and line numbers
        - Whether the cycle is type-only (harmless) or runtime
        """
        cycle_details: list[CycleDetail] = []

        try:
            cycles = list(nx.simple_cycles(graph))
        except nx.NetworkXError:
            return cycle_details

        for cycle in cycles:
            if len(cycle) < 2:
                continue

            detail = CycleDetail(
                files=list(cycle),
            )

            # Collect import lines for each edge in the cycle
            all_type_only = True
            for i in range(len(cycle)):
                source = cycle[i]
                target = cycle[(i + 1) % len(cycle)]

                # Find the edge in the graph
                edge_data = graph.get_edge_data(source, target)
                if edge_data:
                    line_num = edge_data.get("line", 0)
                    detail.import_lines.append(
                        {
                            "source_file": source,
                            "target_file": target,
                            "line": line_num,
                        }
                    )
                    # Check if this is a type-only import
                    is_type_only = self._is_type_only_import(source, target, imports)
                    if not is_type_only:
                        all_type_only = False

            detail.is_type_only = all_type_only
            if all_type_only:
                detail.classification = "harmless"
                detail.description = (
                    "Cycle involves only type-only imports (import type {...}). "
                    "These are erased at compile time and do not create a runtime "
                    "dependency cycle. No action needed."
                )
            else:
                # Check if the cycle is partially type-only (mixed)
                type_only_count = sum(
                    1 for il in detail.import_lines
                    if self._is_type_only_import(il["source_file"], il["target_file"], imports)
                )
                if type_only_count > 0 and type_only_count < len(detail.import_lines):
                    detail.classification = "harmless"
                    detail.description = (
                        f"Cycle is partially type-only ({type_only_count}/{len(detail.import_lines)} "
                        "legs are 'import type'). TypeScript erases type-only imports at compile time, "
                        "making this a compile-time dependency only. This is the standard TanStack Router "
                        "pattern for auto-generated route trees. No action needed."
                    )
                else:
                    detail.classification = "runtime_issue"
                    detail.description = (
                        "Cycle involves runtime imports. This may cause initialization "
                        "order issues. Consider breaking the cycle by extracting shared "
                        "dependencies into a separate module."
                    )

            cycle_details.append(detail)

        return cycle_details

    # ── Isolated file analysis ───────────────────────────────────────────

    def _check_dynamic_imports(self, file_path: str, all_files: list, imports: list) -> list[str]:
        """Search for dynamic imports of a file in the codebase.

        Looks for patterns like:
        - import("./path")
        - import("module")
        - require("module")
        """
        # Get the file's relative path for matching
        try:
            rel_path = Path(file_path).relative_to(self.cfg.project_root)
        except ValueError:
            rel_path = Path(file_path)

        # Get the stem (without extension) for matching
        stem = str(rel_path).replace("\\", "/")
        for ext in [".ts", ".tsx", ".js", ".jsx", ".py"]:
            if stem.endswith(ext):
                stem = stem[: -len(ext)]
                break

        # The module name as it would appear in a dynamic import
        module_variants = [
            f"./{Path(stem).name}",
            f"./{Path(file_path).stem}",
            str(rel_path).replace("\\", "/"),
            stem,
        ]

        dynamic_importers: list[str] = []

        for sf_path in all_files:
            if sf_path == file_path:
                continue
            try:
                with open(sf_path, encoding="utf-8") as f:
                    content = f.read()
            except (OSError, UnicodeDecodeError):
                continue

            # Check for dynamic import patterns
            for variant in module_variants:
                # import("./module") or import("module")
                if f'import("{variant}")' in content or f"import('{variant}')" in content:
                    dynamic_importers.append(sf_path)
                    break
                # await import("./module")
                if f'import("{variant}")' in content:
                    dynamic_importers.append(sf_path)
                    break

            if sf_path in dynamic_importers:
                continue

            # Also check for require("./module") in JS
            for variant in module_variants:
                if f'require("{variant}")' in content or f"require('{variant}')" in content:
                    dynamic_importers.append(sf_path)
                    break

        return dynamic_importers

    def _classify_isolated_file(
        self,
        file_path: str,
        all_files: list,
        imports: list,
    ) -> IsolatedFileDetail:
        """Classify an isolated file (no import relationships in graph)."""
        try:
            rel_path = str(Path(file_path).relative_to(self.cfg.project_root)).replace("\\", "/")
        except ValueError:
            rel_path = file_path

        detail = IsolatedFileDetail(
            file_path=file_path,
            relative_path=rel_path,
        )

        filename = Path(file_path).name

        # Check if it's an entry point
        if filename in self.ENTRY_POINT_NAMES:
            detail.is_entry_point = True
            detail.classification = "valid_standalone"
            detail.purpose = "Application entry point"
            detail.description = (
                f"{filename} is an entry point file. Entry points are typically "
                "not imported by other files — they are invoked directly."
            )
            return detail

        # Check for dynamic imports
        dynamic_importers = self._check_dynamic_imports(file_path, all_files, imports)
        if dynamic_importers:
            detail.has_dynamic_imports = True
            detail.dynamic_imports_in = dynamic_importers
            detail.classification = "dynamically_loaded"
            importers_rel = []
            for imp_path in dynamic_importers:
                try:
                    imp_rel = str(Path(imp_path).relative_to(self.cfg.project_root)).replace("\\", "/")
                except ValueError:
                    imp_rel = imp_path
                importers_rel.append(imp_rel)
            detail.purpose = "Dynamically imported module"
            detail.description = (
                f"File is dynamically imported via `import()` or `require()` "
                f"by: {', '.join(importers_rel)}. The import graph's static "
                "analysis does not capture dynamic imports, so this file "
                "appears isolated despite being loaded at runtime."
            )
            return detail

        # Check if file is empty/placeholder
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()
            stripped = content.strip()
            if len(stripped) < 50 or "do not edit" in stripped.lower() or "auto-generated" in stripped.lower():
                detail.classification = "valid_standalone"
                detail.purpose = "Placeholder or auto-generated file"
                detail.description = (
                    "File is intentionally blank or auto-generated. "
                    "No imports or exports expected."
                )
                return detail
        except (OSError, UnicodeDecodeError):
            pass

        # Check if file has exports (exported but never imported)
        has_exports = False
        for imp in imports:
            if imp.source_file == file_path:
                has_exports = True
                break

        if has_exports:
            detail.classification = "potentially_unused"
            detail.purpose = "Exported but never statically imported"
            detail.description = (
                "File exports functions/values but no other file in the "
                "codebase statically imports them. This may indicate the "
                "file is unused, or it may be loaded dynamically in a way "
                "that the discovery could not detect."
            )
        else:
            detail.classification = "potentially_unused"
            detail.purpose = "No imports or exports detected"
            detail.description = (
                "File has no import relationships and no detected exports. "
                "This may indicate unused code or a discovery limitation."
            )

        return detail

    # ── Main report generation ──────────────────────────────────────────

    def generate_report(
        self,
        inventory: FeatureInventory,
        graph: nx.DiGraph | None = None,
        vitest_config_exists: bool = False,
        pytest_config_exists: bool = False,
        coverage_data: CoverageData | None = None,
    ) -> HealthReport:
        """Generate a health report from a feature inventory.

        Args:
            inventory: The complete feature inventory from a discovery scan.
            graph: Optional dependency graph for statistics.
            vitest_config_exists: Whether vitest.config.ts exists.
            pytest_config_exists: Whether pytest.ini/pyproject.toml exists.
            coverage_data: Optional actual code coverage measurement.

        Returns:
            A HealthReport with all metrics filled in.
        """
        # Language breakdown
        lang_counter: Counter[str] = Counter()
        for sf in inventory.source_files:
            lang_counter[sf.language.value] += 1

        # Route breakdown by framework
        route_counter: Counter[str] = Counter()
        for r in inventory.routes:
            route_counter[r.framework.value] += 1

        # Test discovery ratio (test files / source files) — NOT actual coverage
        source_count = len(inventory.source_files)
        aiss_test_count = len(inventory.test_files)
        agent_test_count = len(inventory.agent_test_files)
        total_test_count = aiss_test_count + agent_test_count
        discovery_ratio = round(total_test_count / source_count, 4) if source_count > 0 else 0.0

        # Dependency graph stats
        graph_nodes = 0
        graph_edges = 0
        cycle_details: list[CycleDetail] = []
        isolated_details: list[IsolatedFileDetail] = []

        if graph is not None and graph.number_of_nodes() > 0:
            graph_nodes = graph.number_of_nodes()
            graph_edges = graph.number_of_edges()

            # Cycle analysis
            cycle_details = self._analyze_cycles(graph, inventory.imports)

            # Isolated file analysis
            all_source_paths = [sf.path for sf in inventory.source_files]
            isolated_nodes = list(nx.isolates(graph))
            for node in isolated_nodes:
                # Skip external module nodes (they have language="external")
                node_data = graph.nodes.get(node, {})
                if node_data.get("language") == "external":
                    continue
                detail = self._classify_isolated_file(node, all_source_paths, inventory.imports)
                isolated_details.append(detail)

        # Test classification
        test_classification = TestSuiteClassification(
            aiss_app_tests=inventory.test_files,
            agent_tests=inventory.agent_test_files,
            aiss_app_test_count=aiss_test_count,
            agent_test_count=agent_test_count,
        )

        # Detect issues
        issues: list[str] = []

        # No tests at all
        if total_test_count == 0 and source_count > 0:
            issues.append("No test files discovered in the repository")

        # Low test discovery ratio
        if source_count > 0 and discovery_ratio < 0.05:
            issues.append(
                f"Low test discovery ratio: {discovery_ratio:.2%} "
                f"({total_test_count} test files / {source_count} source files)"
            )

        # Actual coverage issues
        if coverage_data is not None:
            if coverage_data.python_line_coverage < 50.0:
                issues.append(
                    f"Low Python code coverage: {coverage_data.python_line_coverage:.1f}% "
                    f"(measured by {coverage_data.coverage_tool})"
                )
            if not coverage_data.js_ts_coverage_available:
                issues.append("JS/TS coverage not measured (vitest --coverage unavailable or failed)")
        else:
            issues.append("Actual code coverage not measured (run coverage analysis)")

        # Missing config files
        if not vitest_config_exists:
            issues.append("No vitest configuration found")
        if not pytest_config_exists and source_count > 0:
            issues.append("No pytest configuration found for Python tests")

        # Empty source files
        empty_files = [sf for sf in inventory.source_files if sf.line_count == 0]
        if empty_files:
            issues.append(f"{len(empty_files)} empty source file(s) found")

        # Cycle issues
        runtime_cycles = [c for c in cycle_details if c.classification == "runtime_issue"]
        harmless_cycles = [c for c in cycle_details if c.classification == "harmless"]
        if runtime_cycles:
            issues.append(
                f"{len(runtime_cycles)} runtime circular dependency cycle(s) detected "
                "(requires architectural correction)"
            )
        if harmless_cycles:
            issues.append(
                f"{len(harmless_cycles)} harmless type-only circular dependency cycle(s) detected "
                "(no runtime impact, no action needed)"
            )

        # Isolated file issues
        unused_files = [d for d in isolated_details if d.classification == "potentially_unused"]
        discovery_issues = [d for d in isolated_details if d.classification == "discovery_issue"]
        if unused_files:
            names = [Path(d.file_path).name for d in unused_files]
            issues.append(
                f"{len(unused_files)} potentially unused file(s) with no import relationships: "
                f"{', '.join(names)}"
            )
        if discovery_issues:
            issues.append(
                f"{len(discovery_issues)} file(s) with discovery issues (dynamically loaded but not detected)"
            )

        return HealthReport(
            total_source_files=source_count,
            total_functions=len(inventory.functions),
            total_classes=len(inventory.classes),
            total_routes=len(inventory.routes),
            total_test_files=total_test_count,
            total_dependencies=len(inventory.dependencies),
            languages=dict(lang_counter),
            test_discovery_ratio=discovery_ratio,
            test_coverage_ratio=coverage_data.python_line_coverage if coverage_data else 0.0,
            actual_coverage=coverage_data,
            dependency_graph_nodes=graph_nodes,
            dependency_graph_edges=graph_edges,
            has_vitest_config=vitest_config_exists,
            has_pytest_config=pytest_config_exists,
            route_breakdown=dict(route_counter),
            cycle_details=cycle_details,
            isolated_file_details=isolated_details,
            test_classification=test_classification,
            issues=issues,
            metadata={
                "scan_duration_ms": inventory.scan_duration_ms,
                "total_imports": len(inventory.imports),
                "dependency_edges": len(inventory.dependency_edges),
                "aiss_app_test_count": aiss_test_count,
                "agent_test_count": agent_test_count,
            },
        )

    def format_report_text(self, report: HealthReport) -> str:
        """Format a health report as human-readable text."""
        lines = [
            "=" * 60,
            "AISS Engineering Health Report",
            f"Generated: {report.scanned_at.isoformat()}",
            "=" * 60,
            "",
            f"Source files:      {report.total_source_files}",
            f"Functions:         {report.total_functions}",
            f"Classes:           {report.total_classes}",
            f"Routes:            {report.total_routes}",
            f"Test files:        {report.total_test_files}",
            f"Dependencies:      {report.total_dependencies}",
            "",
            "Language breakdown:",
        ]
        for lang, count in sorted(report.languages.items()):
            lines.append(f"  {lang}: {count}")

        lines.append("")
        lines.append("Route breakdown:")
        for framework, count in sorted(report.route_breakdown.items()):
            lines.append(f"  {framework}: {count}")

        # Test classification
        if report.test_classification:
            tc = report.test_classification
            lines.append("")
            lines.append("Test classification:")
            lines.append(f"  AISS app tests:   {tc.aiss_app_test_count}")
            lines.append(f"  Agent tests:     {tc.agent_test_count}")

        # Coverage metrics
        lines.append("")
        lines.append(f"Test discovery ratio: {report.test_discovery_ratio:.2%}")
        if report.actual_coverage:
            cov = report.actual_coverage
            lines.append(f"Python line coverage: {cov.python_line_coverage:.1f}%")
            lines.append(f"Python branch coverage: {cov.python_branch_coverage:.1f}%")
            lines.append(f"Python files covered: {cov.python_files_covered}/{cov.python_files_total}")
            lines.append(f"JS/TS coverage: {'available' if cov.js_ts_coverage_available else 'not available'}")
            if cov.js_ts_coverage_available:
                lines.append(f"  JS/TS line coverage: {cov.js_ts_line_coverage:.1f}%")
        else:
            lines.append("Actual code coverage: not measured")

        lines.append("")
        lines.append(f"Dependency graph: {report.dependency_graph_nodes} nodes, {report.dependency_graph_edges} edges")
        lines.append(f"Vitest config: {'yes' if report.has_vitest_config else 'no'}")
        lines.append(f"Pytest config: {'yes' if report.has_pytest_config else 'no'}")

        # Cycle details
        if report.cycle_details:
            lines.append("")
            lines.append(f"Circular dependencies ({len(report.cycle_details)}):")
            for i, cycle in enumerate(report.cycle_details):
                lines.append(f"  Cycle {i + 1}: {' -> '.join(Path(f).name for f in cycle.files)}")
                lines.append(f"    Classification: {cycle.classification}")
                lines.append(f"    Type-only: {cycle.is_type_only}")
                lines.append(f"    {cycle.description}")
                for il in cycle.import_lines:
                    src_name = Path(il["source_file"]).name
                    tgt_name = Path(il["target_file"]).name
                    lines.append(f"    {src_name} -> {tgt_name} (line {il['line']})")

        # Isolated file details
        if report.isolated_file_details:
            lines.append("")
            lines.append(f"Isolated files ({len(report.isolated_file_details)}):")
            for detail in report.isolated_file_details:
                lines.append(f"  {detail.relative_path}")
                lines.append(f"    Classification: {detail.classification}")
                lines.append(f"    Purpose: {detail.purpose}")
                if detail.has_dynamic_imports:
                    importers = [Path(p).name for p in detail.dynamic_imports_in]
                    lines.append(f"    Dynamically imported by: {', '.join(importers)}")
                lines.append(f"    {detail.description}")

        if report.issues:
            lines.append("")
            lines.append(f"Issues ({len(report.issues)}):")
            for issue in report.issues:
                lines.append(f"  - {issue}")
        else:
            lines.append("")
            lines.append("No issues detected.")

        lines.append("")
        lines.append("=" * 60)
        return "\n".join(lines)

    def format_report_json(self, report: HealthReport) -> str:
        """Format a health report as JSON."""
        return report.model_dump_json(indent=2)
