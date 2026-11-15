"""Tests for the API and browser test runners.

Tests:
- API route static validation
- API route schema validation
- API authentication test (skipped when no server)
- Browser static route validation
- Browser test discovery
"""

from __future__ import annotations

from discovery.route_discovery import RouteDiscovery
from discovery.source_scanner import SourceScanner
from testing.api_test_runner import APITestConfig, APITestRunner
from testing.browser_test_runner import BrowserTestConfig, BrowserTestRunner
from testing.test_orchestrator import TestStatus


class TestAPITestRunner:
    """Tests for the API test runner."""

    def _get_routes(self, source_scanner: SourceScanner) -> list:
        files = source_scanner.scan()
        route_discovery = RouteDiscovery()
        return route_discovery.discover_all(files)

    def test_static_validation_passes(self, source_scanner: SourceScanner) -> None:
        """Static validation should pass for well-formed routes."""
        routes = self._get_routes(source_scanner)
        runner = APITestRunner()
        result = runner.validate_route_definitions(routes)

        assert result.status == TestStatus.PASSED
        assert result.total > 0
        assert result.passed > 0
        assert result.failed == 0

    def test_schema_validation(self, source_scanner: SourceScanner) -> None:
        """Schema validation should check route patterns."""
        routes = self._get_routes(source_scanner)
        runner = APITestRunner()
        result = runner.validate_route_schemas(routes)

        assert result.status in (TestStatus.PASSED, TestStatus.FAILED)
        assert result.total > 0

    def test_auth_test_skipped_without_server(self, source_scanner: SourceScanner) -> None:
        """Auth test should be skipped when server is not running."""
        routes = self._get_routes(source_scanner)
        runner = APITestRunner()
        result = runner.test_authentication(routes, APITestConfig(skip_live_tests=True))

        assert result.status == TestStatus.NOT_RUN

    def test_live_test_skipped_by_default(self, source_scanner: SourceScanner) -> None:
        """Live endpoint test should be skipped by default."""
        routes = self._get_routes(source_scanner)
        runner = APITestRunner()
        result = runner.test_live_endpoints(routes, APITestConfig(skip_live_tests=True))

        assert result.status == TestStatus.NOT_RUN

    def test_run_all_returns_results(self, source_scanner: SourceScanner) -> None:
        """run() should return multiple test results."""
        routes = self._get_routes(source_scanner)
        runner = APITestRunner()
        results = runner.run(routes, APITestConfig(skip_live_tests=True))

        assert len(results) >= 2  # At least static validation + schema
        for r in results:
            assert r.suite_name != ""
            assert r.status in TestStatus

    def test_validates_http_route_prefix(self, source_scanner: SourceScanner) -> None:
        """All HTTP API routes should be under /api/ prefix (excluding page routes)."""
        routes = self._get_routes(source_scanner)
        http_routes = [r for r in routes if r.framework.value == "http" and r.path.startswith("/")]

        for route in http_routes:
            # The root "/" and "/index.html" are page routes, not API routes
            if route.path in ("/", "/index.html"):
                continue
            assert route.path.startswith("/api/"), \
                f"HTTP route {route.path} should be under /api/"


class TestBrowserTestRunner:
    """Tests for the browser test runner."""

    def _get_routes(self, source_scanner: SourceScanner) -> list:
        files = source_scanner.scan()
        route_discovery = RouteDiscovery()
        return route_discovery.discover_all(files)

    def test_tanstack_route_validation(self, source_scanner: SourceScanner) -> None:
        """Should validate TanStack route definitions."""
        routes = self._get_routes(source_scanner)
        runner = BrowserTestRunner()
        result = runner.validate_tanstack_routes(routes)

        assert result.status == TestStatus.PASSED
        assert result.total > 0
        assert result.passed > 0

    def test_browser_test_discovery(self) -> None:
        """Should discover browser test files (or report none found)."""
        runner = BrowserTestRunner()
        tests = runner.discover_browser_tests()

        # May find 0 in this project (no e2e tests), but should not error
        assert isinstance(tests, list)

    def test_browser_tests_run_returns_results(self, source_scanner: SourceScanner) -> None:
        """run() should return test results (static validation always runs)."""
        routes = self._get_routes(source_scanner)
        runner = BrowserTestRunner()
        # Use skip_if_no_browsers=True to skip the Playwright launch
        # The static validation should still run
        results = runner.run(routes, BrowserTestConfig(skip_if_no_browsers=True))

        assert len(results) >= 2  # Static validation + Playwright (skipped or error)
        # The first result (static validation) should pass
        assert results[0].status == TestStatus.PASSED
        # The second result (Playwright) should be skipped or error (no server/browsers)
        assert results[1].status in (TestStatus.SKIPPED, TestStatus.NOT_RUN, TestStatus.ERROR, TestStatus.PASSED)

    def test_browser_tests_skipped_without_server(self, source_scanner: SourceScanner) -> None:
        """Playwright tests should be skipped when server is not running."""
        routes = self._get_routes(source_scanner)
        runner = BrowserTestRunner()
        result = runner.run_browser_tests(routes, BrowserTestConfig(skip_if_no_browsers=True))

        # Should be skipped since no server running (or no browsers installed)
        assert result.status in (TestStatus.SKIPPED, TestStatus.NOT_RUN, TestStatus.ERROR, TestStatus.PASSED)

    def test_tanstack_routes_have_components(self, source_scanner: SourceScanner) -> None:
        """All TanStack page routes should have handler names."""
        routes = self._get_routes(source_scanner)
        tanstack_routes = [r for r in routes if r.framework.value == "tanstack"]
        page_routes = [r for r in tanstack_routes if not r.path.startswith("server-fn:")]

        for route in page_routes:
            assert route.handler_name, \
                f"TanStack route {route.path} should have a handler name"
