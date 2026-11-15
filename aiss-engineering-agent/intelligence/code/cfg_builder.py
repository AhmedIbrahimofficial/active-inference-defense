"""Control Flow Graph builder using Python's stdlib ast module.

Handles: if/elif/else, for/while/break/continue, try/except/finally/raise,
return, async/await, with statements.

CFG nodes are basic blocks. Edges represent possible control flow.
Unreachable blocks (no predecessor except entry) are detected.
"""

from __future__ import annotations

import ast
import logging
import uuid
from typing import Any

from intelligence.code.code_models import CFGBlock, ControlFlowGraph

logger = logging.getLogger(__name__)


class CFGBuilder:
    """Builds Control Flow Graphs for Python functions."""

    def build_function_cfg(
        self, source: str, func_name: str, entity_id: str = ""
    ) -> ControlFlowGraph:
        """Build a CFG for a named function in the given source string.

        Returns an empty CFG with a parse_error note if the source
        cannot be parsed or the function cannot be found.
        """
        if not entity_id:
            entity_id = f"fn:{func_name}"

        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            cfg = ControlFlowGraph(entity_id=entity_id)
            cfg.exception_paths.append(f"SyntaxError: {exc}")
            return cfg

        # Find the target function
        target_func: ast.FunctionDef | None = None
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name == func_name:
                    target_func = node
                    break

        if target_func is None:
            cfg = ControlFlowGraph(entity_id=entity_id)
            cfg.exception_paths.append(f"Function '{func_name}' not found in source")
            return cfg

        return self._build_cfg_for_func(target_func, entity_id)

    def build_cfg_for_node(
        self, func_node: Any, entity_id: str
    ) -> ControlFlowGraph:
        """Build a CFG directly from an ast.FunctionDef node."""
        return self._build_cfg_for_func(func_node, entity_id)

    # ── Internal CFG construction ──────────────────────────────────────

    def _build_cfg_for_func(
        self, func: ast.FunctionDef, entity_id: str
    ) -> ControlFlowGraph:
        """Core CFG construction algorithm."""
        builder = _CFGConstructor(entity_id)
        builder.build(func.body)
        return builder.finalize()


class _CFGConstructor:
    """Stateful CFG constructor for one function body."""

    def __init__(self, entity_id: str) -> None:
        self.entity_id = entity_id
        self.blocks: list[CFGBlock] = []
        self._block_index: dict[str, CFGBlock] = {}

        # Create entry and exit blocks immediately
        self.entry = self._new_block("entry", "entry")
        self.exit = self._new_block("exit_block", "exit")

        self._current_bid = self.entry.block_id
        # Stacks for break/continue resolution
        self._break_targets: list[str] = []
        self._continue_targets: list[str] = []

    def _new_block(self, name_hint: str, block_type: str) -> CFGBlock:
        bid = f"{name_hint}_{uuid.uuid4().hex[:6]}"
        block = CFGBlock(block_id=bid, block_type=block_type)
        self.blocks.append(block)
        self._block_index[bid] = block
        return block

    def _current_block(self) -> CFGBlock:
        return self._block_index[self._current_bid]

    def _add_edge(self, from_bid: str, to_bid: str) -> None:
        fb = self._block_index.get(from_bid)
        tb = self._block_index.get(to_bid)
        if fb and to_bid not in fb.successors:
            fb.successors.append(to_bid)
        if tb and from_bid not in tb.predecessors:
            tb.predecessors.append(from_bid)

    def _switch_to(self, block: CFGBlock) -> None:
        self._current_bid = block.block_id

    def build(self, stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            self._process_stmt(stmt)

    def _process_stmt(self, stmt: ast.stmt) -> None:
        cur = self._current_block()

        if isinstance(stmt, (ast.Return,)):
            cur.statement_count += 1
            cur.start_line = cur.start_line or getattr(stmt, "lineno", 0)
            cur.end_line = getattr(stmt, "lineno", 0)
            # Flow goes to exit
            self._add_edge(cur.block_id, self.exit.block_id)
            # Create a new unreachable block for statements after return
            dead = self._new_block("dead", "basic")
            self._switch_to(dead)

        elif isinstance(stmt, ast.Raise):
            cur.statement_count += 1
            cur.end_line = getattr(stmt, "lineno", 0)
            if cur.block_id not in self.exit.predecessors:
                self._add_edge(cur.block_id, self.exit.block_id)
            self.exit.block_type = "exit"
            dead = self._new_block("dead_raise", "basic")
            self._switch_to(dead)

        elif isinstance(stmt, (ast.If,)):
            cur.statement_count += 1
            cur.start_line = cur.start_line or getattr(stmt, "lineno", 0)
            cur.end_line = getattr(stmt, "lineno", 0)

            # True branch
            true_block = self._new_block("if_true", "branch_true")
            self._add_edge(cur.block_id, true_block.block_id)
            self._switch_to(true_block)
            self.build(stmt.body)
            true_exit = self._current_bid

            # False/elif branch
            false_block = self._new_block("if_false", "branch_false")
            self._add_edge(cur.block_id, false_block.block_id)
            self._switch_to(false_block)
            if stmt.orelse:
                self.build(stmt.orelse)
            false_exit = self._current_bid

            # Merge block
            merge = self._new_block("if_merge", "basic")
            self._add_edge(true_exit, merge.block_id)
            self._add_edge(false_exit, merge.block_id)
            self._switch_to(merge)

        elif isinstance(stmt, (ast.While, ast.For)):
            cur.statement_count += 1
            cur.end_line = getattr(stmt, "lineno", 0)

            header = self._new_block("loop_header", "loop_header")
            self._add_edge(cur.block_id, header.block_id)
            self._switch_to(header)

            body_block = self._new_block("loop_body", "loop_body")
            after_loop = self._new_block("loop_after", "basic")

            # Edge: header → body (loop taken)
            self._add_edge(header.block_id, body_block.block_id)
            # Edge: header → after (loop not taken / condition false)
            self._add_edge(header.block_id, after_loop.block_id)

            self._break_targets.append(after_loop.block_id)
            self._continue_targets.append(header.block_id)

            self._switch_to(body_block)
            self.build(stmt.body)
            body_exit = self._current_bid
            # Back edge: body → header
            self._add_edge(body_exit, header.block_id)

            if stmt.orelse:
                self._switch_to(after_loop)
                self.build(stmt.orelse)

            self._break_targets.pop()
            self._continue_targets.pop()
            self._switch_to(after_loop)

        elif isinstance(stmt, ast.Break):
            cur.statement_count += 1
            if self._break_targets:
                self._add_edge(cur.block_id, self._break_targets[-1])
            dead = self._new_block("dead_break", "basic")
            self._switch_to(dead)

        elif isinstance(stmt, ast.Continue):
            cur.statement_count += 1
            if self._continue_targets:
                self._add_edge(cur.block_id, self._continue_targets[-1])
            dead = self._new_block("dead_continue", "basic")
            self._switch_to(dead)

        elif isinstance(stmt, ast.Try):
            cur.statement_count += 1
            cur.end_line = getattr(stmt, "lineno", 0)

            # Try body
            try_block = self._new_block("try_body", "try_body")
            self._add_edge(cur.block_id, try_block.block_id)
            self._switch_to(try_block)
            self.build(stmt.body)
            try_exit = self._current_bid

            # Merge after try/except
            after_try = self._new_block("try_after", "basic")

            # Exception handlers
            for handler in stmt.handlers:
                exc_block = self._new_block("except", "except_handler")
                # From the try body, an exception can go to any handler
                self._add_edge(try_block.block_id, exc_block.block_id)
                self._switch_to(exc_block)
                self.build(handler.body)
                self._add_edge(self._current_bid, after_try.block_id)

            # Normal exit from try body
            self._add_edge(try_exit, after_try.block_id)

            # Finally block
            if stmt.finalbody:
                finally_block = self._new_block("finally", "finally_body")
                self._add_edge(after_try.block_id, finally_block.block_id)
                self._switch_to(finally_block)
                self.build(stmt.finalbody)
                final_exit = self._current_bid
                new_after = self._new_block("after_finally", "basic")
                self._add_edge(final_exit, new_after.block_id)
                self._switch_to(new_after)
            else:
                self._switch_to(after_try)

        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            cur.statement_count += 1
            cur.end_line = getattr(stmt, "lineno", 0)
            self.build(stmt.body)

        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # Nested definition — just count it, don't recurse into it
            cur.statement_count += 1
            cur.end_line = getattr(stmt, "lineno", 0)

        else:
            # Regular statement
            cur.statement_count += 1
            line = getattr(stmt, "lineno", 0)
            if not cur.start_line:
                cur.start_line = line
            if line:
                cur.end_line = line

    def finalize(self) -> ControlFlowGraph:
        """Wire final block to exit and compute reachability."""
        cur = self._current_block()
        # Connect the last current block to exit if it's not dead
        if cur.block_id != self.exit.block_id:
            if cur.block_id not in self.exit.predecessors:
                self._add_edge(cur.block_id, self.exit.block_id)

        # Detect unreachable blocks (no predecessors, not entry)
        reachable: set[str] = set()
        queue = [self.entry.block_id]
        while queue:
            bid = queue.pop()
            if bid in reachable:
                continue
            reachable.add(bid)
            block = self._block_index.get(bid)
            if block:
                queue.extend(block.successors)

        has_unreachable = any(
            bid not in reachable
            for bid in self._block_index
        )

        exception_paths = [
            b.block_id for b in self.blocks
            if b.block_type == "except_handler"
        ]

        # Remove empty blocks that add no value (optional cleanup)
        # Keep all for now — accurate representation is more important

        return ControlFlowGraph(
            entity_id=self.entity_id,
            blocks=self.blocks,
            entry_block_id=self.entry.block_id,
            exit_block_ids=[self.exit.block_id],
            has_unreachable=has_unreachable,
            exception_paths=exception_paths,
        )
