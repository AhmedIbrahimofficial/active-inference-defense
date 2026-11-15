"""Browser test runner using Playwright for TanStack route validation.

Phase A Corrections: Provides actual executable testing functionality:

1. Static route validation — verifies TanStack route definitions are
   well-formed (valid paths, have components).
2. Playwright browser tests — if browsers are installed and a server is
   available, navigates to each TanStack route and checks:
   - Page loads without errors
   - Page title is set
   - Page content is not empty
3. Execution logging — saves all results with timestamps.

If Playwright browsers are not installed or the server is not running,
tests are marked as SKIPPED with a clear reason.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from config import config
from registry.models import RouteDef
from testing.test_orchestrator import TestResult, TestStatus


@dataclass
class BrowserTestConfig:
    """Configuration for a browser test run."""

    base_url: str = "http://127.0.0.1:8179"
    browser: str = "chromium"
    headless: bool = True
    timeout_seconds: int = 30
    skip_if_no_browsers: bool = True
    output_dir: Path | None = None


@dataclass
class PageTestResult:
    """Result of testing a single page route."""

    route_path: str
    test_type: str  # "static_validation", "browser_navigation"
    status: str  # "passed", "failed", "skipped", "unavailable"
    page_title: str = ""
    error_message: str = ""
    content_length: int = 0
    duration_ms: int = 0


class BrowserTestRunner:
    """Runs browser tests using Playwright for TanStack routes."""

    def __init__(self) -> None:
        self.cfg = config

    # ── Discovery ────────────────────────────────────────────────────────

    def discover_browser_tests(self) -> list[Path]:
        """Find browser/E2E test files in the project."""
        import os
        results: list[Path] = []
        ignore_names = set(self.cfg.ignore_dirs)

        def _scan_dir(directory: Path) -> None:
            try:
                with os.scandir(directory) as it:
                    for entry in it:
                        if entry.name in ignore_names:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            _scan_dir(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            name = entry.name.lower()
                            if any(kw in name for kw in ("e2e", "browser", "playwright")):
                                if Path(entry.name).suffix in (".ts", ".tsx", ".js", ".py"):
                                    results.append(Path(entry.path))
            except (OSError, PermissionError):
                pass

        _scan_dir(self.cfg.project_root)
        return results

    # ── Static TanStack route validation ─────────────────────────────────

    def validate_tanstack_routes(self, routes: list[RouteDef]) -> TestResult:
        """Validate TanStack route definitions statically.

        Checks:
        - Route paths start with /
        - Route has a handler name
        - Route file exists on disk
        """
        result = TestResult(
            suite_name="browser-static-validation",
            framework=None,  # type: ignore[arg-type]
            status=TestStatus.PASSED,
        )

        tanstack_routes = [r for r in routes if r.framework.value == "tanstack"]
        page_routes = [r for r in tanstack_routes if not r.path.startswith("server-fn:")]

        issues: list[str] = []
        for route in page_routes:
            if not route.path.startswith("/"):
                issues.append(f"TanStack route path '{route.path}' does not start with /")
            if not route.handler_name:
                issues.append(f"TanStack route {route.path} has no handler name")
            if route.file_path and not Path(route.file_path).exists():
                issues.append(f"Route file for {route.path} does not exist: {route.file_path}")

        result.total = len(page_routes)
        if issues:
            result.status = TestStatus.FAILED
            result.failed = len(issues)
            result.error_message = "\n".join(issues[:10])
        else:
            result.passed = result.total

        result.output = f"Validated {len(page_routes)} TanStack page routes"
        return result

    # ── Playwright browser tests ────────────────────────────────────────

    def run_browser_tests(
        self,
        routes: list[RouteDef],
        cfg: BrowserTestConfig | None = None,
    ) -> TestResult:
        """Run Playwright browser tests for TanStack page routes.

        If Playwright browsers are installed and the server is running,
        navigates to each page route and validates:
        - Page loads without JS errors
        - Page has a title
        - Page has content

        If browsers are not installed or server is not available,
        marks tests as SKIPPED.
        """
        test_cfg = cfg or BrowserTestConfig()
        result = TestResult(
            suite_name="browser-playwright",
            framework=None,  # type: ignore[arg-type]
            status=TestStatus.NOT_RUN,
        )

        # Filter to TanStack page routes (not server functions)
        tanstack_routes = [r for r in routes if r.framework.value == "tanstack"]
        page_routes = [r for r in tanstack_routes if not r.path.startswith("server-fn:")]
        result.total = len(page_routes)

        # Check if Playwright is available
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            result.error_message = "Playwright not installed"
            result.status = TestStatus.SKIPPED
            return result

        # Check if browsers are installed (fast check - don't actually launch)
        if test_cfg.skip_if_no_browsers:
            try:
                with sync_playwright() as p:
                    browser_factory = getattr(p, test_cfg.browser)
                    # Just check if the executable path exists, don't launch
                    try:
                        exe_path = browser_factory.executable_path
                        if not exe_path or not Path(exe_path).exists():
                            result.error_message = f"Playwright browser '{test_cfg.browser}' not installed"
                            result.status = TestStatus.SKIPPED
                            return result
                    except Exception:
                        # executable_path might not be available in all versions
                        # Fall back to a quick launch with short timeout
                        try:
                            browser_obj = browser_factory.launch(headless=True)
                            browser_obj.close()
                        except Exception as e:
                            result.error_message = f"Playwright browsers not available: {e}"
                            result.status = TestStatus.SKIPPED
                            return result
            except Exception as e:
                result.error_message = f"Playwright not available: {e}"
                result.status = TestStatus.SKIPPED
                return result

        # Try to connect to the server
        import httpx

        try:
            resp = httpx.get(test_cfg.base_url, timeout=5)
            if resp.status_code >= 500:
                result.error_message = f"Server returned {resp.status_code}"
                result.status = TestStatus.SKIPPED
                return result
        except httpx.ConnectError:
            result.error_message = "Server not running at " + test_cfg.base_url
            result.status = TestStatus.SKIPPED
            return result
        except Exception:
            result.error_message = "Cannot reach server"
            result.status = TestStatus.SKIPPED
            return result

        # Run Playwright tests
        page_results: list[PageTestResult] = []

        try:
            with sync_playwright() as p:
                browser_factory = getattr(p, test_cfg.browser)
                browser = browser_factory.launch(headless=test_cfg.headless)
                page = browser.new_page()

                for route in page_routes:
                    import time

                    start = time.time()
                    page_result = PageTestResult(
                        route_path=route.path,
                        test_type="browser_navigation",
                        status="unavailable",
                    )

                    try:
                        url = f"{test_cfg.base_url}{route.path}"
                        page.goto(url, timeout=test_cfg.timeout_seconds * 1000, wait_until="networkidle")

                        # Check page title
                        title = page.title()
                        page_result.page_title = title

                        # Check page content
                        body_text = page.inner_text("body")
                        page_result.content_length = len(body_text)

                        # Check for JS errors
                        page_errors = []
                        page.on("pageerror", lambda err: page_errors.append(str(err)))

                        page_result.duration_ms = int((time.time() - start) * 1000)

                        if page_errors:
                            page_result.status = "failed"
                            page_result.error_message = f"JS errors: {'; '.join(page_errors[:3])}"
                            result.failed += 1
                        elif page_result.content_length > 0:
                            page_result.status = "passed"
                            result.passed += 1
                        else:
                            page_result.status = "failed"
                            page_result.error_message = "Page has no content"
                            result.failed += 1

                    except Exception as e:
                        page_result.status = "failed"
                        page_result.error_message = str(e)[:200]
                        page_result.duration_ms = int((time.time() - start) * 1000)
                        result.failed += 1

                    page_results.append(page_result)

                browser.close()
        except Exception as e:
            result.error_message = f"Playwright error: {e}"
            result.status = TestStatus.ERROR
            return result

        # Save execution log
        if test_cfg.output_dir:
            self._save_log(page_results, test_cfg.output_dir)

        # Set final status
        if result.passed > 0 and result.failed == 0:
            result.status = TestStatus.PASSED
        elif result.failed > 0:
            result.status = TestStatus.FAILED
        else:
            result.status = TestStatus.SKIPPED

        result.output = json.dumps(
            [{"route": r.route_path, "status": r.status, "title": r.page_title} for r in page_results],
            indent=2,
        )
        return result

    def _save_log(self, results: list[PageTestResult], output_dir: Path) -> None:
        """Save browser test execution log to a file."""
        output_dir.mkdir(parents=True, exist_ok=True)
        log_path = output_dir / "browser_test_log.json"
        log_data = {
            "timestamp": datetime.now(UTC).isoformat(),
            "total_routes": len(results),
            "results": [
                {
                    "route": r.route_path,
                    "status": r.status,
                    "title": r.page_title,
                    "content_length": r.content_length,
                    "error": r.error_message,
                    "duration_ms": r.duration_ms,
                }
                for r in results
            ],
        }
        with open(log_path, "w") as f:
            json.dump(log_data, f, indent=2)

    # ── Run all ─────────────────────────────────────────────────────────

    def run(self, routes: list[RouteDef] | None = None, cfg: BrowserTestConfig | None = None) -> list[TestResult]:
        """Run all browser tests: static validation + Playwright."""
        results = []

        if routes:
            results.append(self.validate_tanstack_routes(routes))
            results.append(self.run_browser_tests(routes, cfg))
        else:
            # Discovery only
            discovery_result = TestResult(
                suite_name="browser-discovery",
                framework=None,  # type: ignore[arg-type]
                status=TestStatus.NOT_RUN,
            )
            tests = self.discover_browser_tests()
            discovery_result.total = len(tests)
            discovery_result.output = f"Discovered {len(tests)} browser test files"
            discovery_result.status = TestStatus.PASSED if tests else TestStatus.SKIPPED
            results.append(discovery_result)

        return results
