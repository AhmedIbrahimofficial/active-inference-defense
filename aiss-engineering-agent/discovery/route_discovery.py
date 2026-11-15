"""Discover API routes and page routes in the AISS repository.

Detects two kinds of routes:

1. **HTTP API routes** in the Node.js agent (``agent/src/server.js``) — these
   are imperative ``if (p === "/api/...")`` patterns.

2. **TanStack file-based routes** (``src/routes/*.tsx``) — these use
   ``createFileRoute("/path")`` or ``createRootRouteWithContext(...)``.
"""

from __future__ import annotations

import re

from config import config
from registry.models import RouteDef, RouteFramework, SourceFile


class RouteDiscovery:
    """Discovers API and page routes in the codebase."""

    def __init__(self) -> None:
        self.cfg = config

    # ── HTTP route patterns for agent/src/server.js ──────────────────────

    # Matches: if (p === "/api/state") or if (p.startsWith("/api/health/"))
    # The pattern stops after the string literal to handle && conditions.
    _HTTP_PATTERN = re.compile(
        r"""
        (?:if\s*\(\s*
            (?:p|url\.pathname|pathname)\s*===\s*
            ['"]([^'"]+)['"]
        )
        |
        (?:if\s*\(\s*
            (?:p|url\.pathname|pathname)\.startsWith\(\s*
            ['"]([^'"]+)['"]
        )
        """,
        re.VERBOSE,
    )

    # Method annotation: p === "/api/foo" && req.method === "POST"
    _METHOD_PATTERN = re.compile(r'req\.method\s*===\s*["\'](\w+)["\']')

    # ── TanStack route patterns ─────────────────────────────────────────

    # createFileRoute("/") or createFileRoute("/docs")
    _FILE_ROUTE_PATTERN = re.compile(
        r'createFileRoute\s*\(\s*["\']([^"\']+)["\']\s*\)'
    )

    # createRootRouteWithContext<...>()(...)
    _ROOT_ROUTE_PATTERN = re.compile(
        r'createRootRouteWithContext\s*<[^>]*>\s*\(\s*\)\s*\('
    )

    # createServerFn({ method: "GET" }) or createServerFn({ method: "POST" })
    _SERVER_FN_PATTERN = re.compile(
        r'createServerFn\s*\(\s*\{\s*method:\s*["\'](\w+)["\']\s*\}\s*\)'
    )

    def discover_http_routes(self, source_files: list[SourceFile]) -> list[RouteDef]:
        """Discover HTTP API routes from Node.js server files.

        Looks for pattern-matched route handlers in JavaScript files,
        particularly in the agent/src/ directory.
        """
        routes: list[RouteDef] = []

        for sf in source_files:
            if sf.language.value not in ("javascript", "typescript"):
                continue

            try:
                with open(sf.path, encoding="utf-8") as f:
                    content = f.read()
            except (OSError, UnicodeDecodeError):
                continue

            lines = content.split("\n")

            for i, line in enumerate(lines):
                # Check for exact match routes: if (p === "/api/state")
                match = self._HTTP_PATTERN.search(line)
                if match:
                    route_path = match.group(1) or match.group(2)
                    if route_path:
                        # Check for method on the same or next few lines
                        method = "GET"
                        for j in range(i, min(i + 3, len(lines))):
                            m = self._METHOD_PATTERN.search(lines[j])
                            if m:
                                method = m.group(1).upper()
                                break

                        routes.append(
                            RouteDef(
                                path=route_path,
                                method=method,
                                file_path=sf.path,
                                line=i + 1,
                                handler_name="",
                                framework=RouteFramework.HTTP,
                            )
                        )

        return routes

    def discover_tanstack_routes(self, source_files: list[SourceFile]) -> list[RouteDef]:
        """Discover TanStack file-based routes from TSX files."""
        routes: list[RouteDef] = []

        for sf in source_files:
            if sf.language.value not in ("tsx", "typescript"):
                continue

            try:
                with open(sf.path, encoding="utf-8") as f:
                    content = f.read()
            except (OSError, UnicodeDecodeError):
                continue

            lines = content.split("\n")

            for i, line in enumerate(lines):
                # createFileRoute("/")
                match = self._FILE_ROUTE_PATTERN.search(line)
                if match:
                    routes.append(
                        RouteDef(
                            path=match.group(1),
                            method="GET",
                            file_path=sf.path,
                            line=i + 1,
                            handler_name="Route",
                            framework=RouteFramework.TANSTACK,
                        )
                    )

                # createRootRouteWithContext (root route "/")
                if self._ROOT_ROUTE_PATTERN.search(line):
                    routes.append(
                        RouteDef(
                            path="/",
                            method="GET",
                            file_path=sf.path,
                            line=i + 1,
                            handler_name="Route",
                            framework=RouteFramework.TANSTACK,
                        )
                    )

                # createServerFn({ method: "POST" }) — server functions
                match = self._SERVER_FN_PATTERN.search(line)
                if match:
                    # Find the exported name on the same line or nearby
                    handler = ""
                    for j in range(max(0, i - 2), min(i + 5, len(lines))):
                        export_match = re.search(
                            r'export\s+const\s+(\w+)', lines[j]
                        )
                        if export_match:
                            handler = export_match.group(1)
                            break

                    routes.append(
                        RouteDef(
                            path=f"server-fn:{handler}" if handler else "server-fn",
                            method=match.group(1).upper(),
                            file_path=sf.path,
                            line=i + 1,
                            handler_name=handler,
                            framework=RouteFramework.TANSTACK,
                        )
                    )

        return routes

    def discover_all(self, source_files: list[SourceFile]) -> list[RouteDef]:
        """Discover all routes (HTTP + TanStack)."""
        routes = self.discover_http_routes(source_files)
        routes.extend(self.discover_tanstack_routes(source_files))
        return routes
