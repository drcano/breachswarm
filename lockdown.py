"""One place that starts breachswarm's agents with only breachswarm's own tools.

`allowed_tools` only skips the permission prompt; it does not take tools away. Without
`tools=[]` the agent still has Claude Code's built-in tools (Bash, Read, Write, ...) on the
HOST, outside the sandbox. Every agent must be built with safe_options().

log_tools()/tool_log() record every tool call the model makes, sandboxed or not, refused or
not. writeup.save_audit() merges them into audit.jsonl.
"""
from __future__ import annotations

import time
from contextvars import ContextVar

from claude_agent_sdk import ClaudeAgentOptions

# Per-run list. Sub-agent tasks copy the context, so they append to the same list.
_LOG: ContextVar[list | None] = ContextVar("tool_log", default=None)
_OUT_CAP = 20000   # same cap as sandbox.py


def safe_options(**kw) -> ClaudeAgentOptions:
    """No built-in tools, no MCP servers but the ones passed in, no user/project settings."""
    return ClaudeAgentOptions(tools=[], strict_mcp_config=True, setting_sources=[], **kw)


def start_log() -> None:
    _LOG.set([])


def tool_log() -> list[dict]:
    return list(_LOG.get() or [])


def _text(content) -> str:
    if isinstance(content, list):
        content = "\n".join(str(c.get("text", c)) if isinstance(c, dict) else str(c) for c in content)
    return str(content or "")[:_OUT_CAP]


def log_tools(msg) -> None:
    """Record every tool call and tool result in one SDK message."""
    if (log := _LOG.get()) is None:
        _LOG.set(log := [])
    content = getattr(msg, "content", None)
    for b in content if isinstance(content, list) else []:
        if hasattr(b, "name") and hasattr(b, "input"):            # ToolUseBlock / ServerToolUseBlock
            log.append({"t": time.time(), "kind": "tool", "id": b.id, "tool": b.name, "input": b.input})
        elif hasattr(b, "tool_use_id"):                           # ToolResultBlock / server results
            log.append({"t": time.time(), "kind": "tool_result", "id": b.tool_use_id,
                        "is_error": bool(getattr(b, "is_error", False)), "output": _text(b.content)})
