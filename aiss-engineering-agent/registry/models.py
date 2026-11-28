"""Pydantic models for the feature registry.

These models represent every kind of artefact the engineering agent discovers
when inspecting the AISS repository: source files, functions, classes, imports,
API routes, test files, and package-level dependencies.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

# ── Enums ──────────────────────────────────────────────────────────────────


class Language(str, Enum):
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    TSX = "tsx"
    JSX = "jsx"
    PYTHON = "python"


class FeatureType(str, Enum):
    FUNCTION = "function"
    CLASS = "class"
    ARROW_FUNCTION = "arrow_function"
    COMPONENT = "component"
    SERVER_FN = "server_fn"
    EXPORT = "export"
    METHOD = "method"


class RouteFramework(str, Enum):
    TANSTACK = "tanstack"
    HTTP = "http"
    EXPRESS = "express"
    UNKNOWN = "unknown"


class TestFramework(str, Enum):
    VITEST = "vitest"
    PYTEST = "pytest"
    UNKNOWN = "unknown"


class DependencyType(str, Enum):
    DEPENDENCY = "dependency"
    DEV_DEPENDENCY = "dev_dependency"
    PEER_DEPENDENCY = "peer_dependency"


# ── Core models ────────────────────────────────────────────────────────────


class SourceFile(BaseModel):
    """A source file discovered in the repository."""

    path: str
    relative_path: str
    language: Language
    size_bytes: int
    line_count: int
    sha256: str = ""


class FunctionDef(BaseModel):
    """A function or method discovered via tree-sitter parsing."""

    name: str
    file_path: str
    language: Language
    feature_type: FeatureType
    start_line: int
    end_line: int
    parameters: list[str] = Field(default_factory=list)
    is_exported: bool = False
    is_async: bool = False


class ClassDef(BaseModel):
    """A class discovered via tree-sitter parsing."""

    name: str
    file_path: str
    language: Language
    start_line: int
    end_line: int
    methods: list[str] = Field(default_factory=list)
    is_exported: bool = False
    super_class: str | None = None


class ImportDef(BaseModel):
    """An import / require statement discovered in a source file."""

    source_file: str
    module: str
    imported_names: list[str] = Field(default_factory=list)
    import_type: str = "import"  # import, require, export
    line: int = 0


class RouteDef(BaseModel):
    """An API route or page route discovered in the codebase."""

    path: str
    method: str = "GET"
    file_path: str
    line: int = 0
    handler_name: str = ""
    framework: RouteFramework = RouteFramework.UNKNOWN


class TestFileDef(BaseModel):
    """A test file discovered in the repository."""

    path: str
    relative_path: str
    language: Language
    framework: TestFramework = TestFramework.UNKNOWN
    test_names: list[str] = Field(default_factory=list)
    line_count: int = 0


class DependencyNode(BaseModel):
    """A package-level dependency from a manifest file."""

    name: str
    version: str
    dep_type: DependencyType
    manifest_file: str


class DependencyEdge(BaseModel):
    """An import-level edge between source files or modules."""

    source_file: str
    target_module: str
    line: int = 0


class FeatureInventory(BaseModel):
    """Aggregated result of a full source discovery scan."""

    source_files: list[SourceFile] = Field(default_factory=list)
    functions: list[FunctionDef] = Field(default_factory=list)
    classes: list[ClassDef] = Field(default_factory=list)
    imports: list[ImportDef] = Field(default_factory=list)
    routes: list[RouteDef] = Field(default_factory=list)
    test_files: list[TestFileDef] = Field(default_factory=list)
    agent_test_files: list[TestFileDef] = Field(default_factory=list)
    dependencies: list[DependencyNode] = Field(default_factory=list)
    dependency_edges: list[DependencyEdge] = Field(default_factory=list)
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scan_duration_ms: int = 0


class CycleDetail(BaseModel):
    """Details about a circular dependency in the import graph."""

    files: list[str] = Field(default_factory=list)
    import_lines: list[dict[str, Any]] = Field(default_factory=list)
    is_type_only: bool = False
    classification: str = ""  # "harmless", "runtime_issue", "unknown"
    description: str = ""


class IsolatedFileDetail(BaseModel):
    """Classification of a file with no import relationships in the graph."""

    file_path: str
    relative_path: str = ""
    classification: str = ""  # "valid_standalone", "dynamically_loaded", "potentially_unused", "discovery_issue"
    purpose: str = ""
    is_entry_point: bool = False
    has_dynamic_imports: bool = False
    dynamic_imports_in: list[str] = Field(default_factory=list)
    description: str = ""


class CoverageData(BaseModel):
    """Actual code coverage measurement data."""

    python_line_coverage: float = 0.0
    python_branch_coverage: float = 0.0
    python_files_covered: int = 0
    python_files_total: int = 0
    js_ts_coverage_available: bool = False
    js_ts_line_coverage: float = 0.0
    js_ts_files_covered: int = 0
    js_ts_files_total: int = 0
    coverage_tool: str = ""
    measured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw_data: dict[str, Any] = Field(default_factory=dict)


class TestSuiteClassification(BaseModel):
    """Separation of AISS application tests from engineering agent tests."""

    aiss_app_tests: list[TestFileDef] = Field(default_factory=list)
    agent_tests: list[TestFileDef] = Field(default_factory=list)
    aiss_app_test_count: int = 0
    agent_test_count: int = 0


class HealthReport(BaseModel):
    """Engineering health report summarising the repository state."""

    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    total_source_files: int = 0
    total_functions: int = 0
    total_classes: int = 0
    total_routes: int = 0
    total_test_files: int = 0
    total_dependencies: int = 0
    languages: dict[str, int] = Field(default_factory=dict)
    test_discovery_ratio: float = 0.0
    test_coverage_ratio: float = 0.0
    actual_coverage: CoverageData | None = None
    dependency_graph_nodes: int = 0
    dependency_graph_edges: int = 0
    has_vitest_config: bool = False
    has_pytest_config: bool = False
    route_breakdown: dict[str, int] = Field(default_factory=dict)
    cycle_details: list[CycleDetail] = Field(default_factory=list)
    isolated_file_details: list[IsolatedFileDetail] = Field(default_factory=list)
    test_classification: TestSuiteClassification | None = None
    issues: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
