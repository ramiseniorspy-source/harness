"""Tool adapters: typed wrappers around CLI security tools."""

from .base import ToolAdapter, ToolResult, ToolSpec, ArgError
from .registry import build_registry, ADAPTERS

__all__ = ["ToolAdapter", "ToolResult", "ToolSpec", "ArgError", "build_registry", "ADAPTERS"]
