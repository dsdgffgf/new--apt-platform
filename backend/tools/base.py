"""
Abstract base class for security tools and singleton ToolRegistry.

Every tool (nmap, hydra, custom exploit, …) inherits from BaseSecurityTool
and is registered through the module-level ``tool_registry`` singleton.
"""

import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, ClassVar, Dict, List, Optional

from loguru import logger
from pydantic import BaseModel, Field


# ═══════════════════════════════════════════════════════════════════════════════
# ToolResult
# ═══════════════════════════════════════════════════════════════════════════════

class ToolResult(BaseModel):
    """Normalised return value for every security tool execution."""

    success: bool
    tool_name: str
    target: str
    output: str = ""
    error: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    duration_ms: float = 0.0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def summary(self) -> str:
        status = "OK" if self.success else "FAIL"
        return f"[{status}] {self.tool_name} @ {self.target} ({self.duration_ms:.0f}ms)"


# ═══════════════════════════════════════════════════════════════════════════════
# BaseSecurityTool
# ═══════════════════════════════════════════════════════════════════════════════

class BaseSecurityTool(ABC):
    """
    Abstract base for all penetration-testing tools.

    Subclasses must set ``tool_name``, ``category``, ``description`` and
    implement ``execute(target, **params)``.

    Parameter validation
    --------------------
    Override ``validate_params`` to whitelist / sanitise inputs before
    execution.  The default implementation always returns ``True``.
    """

    tool_name: ClassVar[str] = "__base__"
    category: ClassVar[str] = "general"
    description: ClassVar[str] = ""

    @abstractmethod
    async def execute(self, target: str, **params: Any) -> ToolResult:
        """Run the tool and return a structured result."""
        ...

    def validate_target(self, target: str) -> bool:
        """Basic target sanity — override for tool-specific constraints."""
        if not target or not target.strip():
            return False
        return True

    def validate_params(self, params: Dict[str, Any]) -> bool:
        """Override to whitelist parameters.  Default: accept anything."""
        return True

    async def run(self, target: str, **params: Any) -> ToolResult:
        """
        Public entry-point: validate → execute → time → return.

        Subclasses should override ``execute``, not this method.
        """
        t0 = time.perf_counter()

        if not self.validate_target(target):
            return ToolResult(
                success=False,
                tool_name=self.tool_name,
                target=target,
                error=f"Invalid target: {target!r}",
            )

        if not self.validate_params(params):
            return ToolResult(
                success=False,
                tool_name=self.tool_name,
                target=target,
                error=f"Invalid parameters: {params!r}",
            )

        try:
            result = await self.execute(target, **params)
        except Exception as exc:
            logger.exception(f"[{self.tool_name}] unhandled exception on {target}")
            result = ToolResult(
                success=False,
                tool_name=self.tool_name,
                target=target,
                error=f"{type(exc).__name__}: {exc}",
            )

        result.duration_ms = (time.perf_counter() - t0) * 1000
        result.timestamp = datetime.now(timezone.utc)
        logger.info(result.summary)
        return result


# ═══════════════════════════════════════════════════════════════════════════════
# ToolRegistry — thread-safe singleton
# ═══════════════════════════════════════════════════════════════════════════════

class ToolRegistry:
    """
    Singleton registry for ``BaseSecurityTool`` instances.

    Usage::

        from tools.base import tool_registry
        from tools.nmap_tool import NmapTool

        tool_registry.register(NmapTool())
        result = await tool_registry.execute("nmap", "10.0.0.1", ports="22,80,443")
    """

    _instance: ClassVar[Optional["ToolRegistry"]] = None
    _tools: Dict[str, BaseSecurityTool]

    def __new__(cls) -> "ToolRegistry":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._tools = {}
        return cls._instance

    # ── registration ──────────────────────────────────────────────────

    def register(self, tool: BaseSecurityTool) -> None:
        name = tool.tool_name
        if name in self._tools:
            logger.warning(f"Tool '{name}' is being overwritten in registry")
        self._tools[name] = tool
        logger.debug(f"Tool registered: {name} (category={tool.category})")

    def unregister(self, name: str) -> bool:
        return self._tools.pop(name, None) is not None

    # ── lookup ────────────────────────────────────────────────────────

    def get(self, name: str) -> Optional[BaseSecurityTool]:
        return self._tools.get(name)

    def list_tools(self) -> List[str]:
        return sorted(self._tools.keys())

    def list_by_category(self, category: str) -> List[str]:
        return sorted(
            n for n, t in self._tools.items() if t.category == category
        )

    @property
    def tool_count(self) -> int:
        return len(self._tools)

    # ── execution ─────────────────────────────────────────────────────

    async def execute(
        self, name: str, target: str, **params: Any
    ) -> ToolResult:
        """Look up a tool by name and run it against *target*."""
        tool = self._tools.get(name)
        if tool is None:
            return ToolResult(
                success=False,
                tool_name=name,
                target=target,
                error=f"Unknown tool: '{name}'. Registered: {self.list_tools()}",
            )
        return await tool.run(target, **params)

    # ── bulk execution ────────────────────────────────────────────────

    async def execute_many(
        self,
        name: str,
        targets: List[str],
        **params: Any,
    ) -> List[ToolResult]:
        """Run the same tool against multiple targets concurrently."""
        import asyncio

        tool = self._tools.get(name)
        if tool is None:
            return [
                ToolResult(
                    success=False,
                    tool_name=name,
                    target=t,
                    error=f"Unknown tool: '{name}'",
                )
                for t in targets
            ]
        coros = [tool.run(t, **params) for t in targets]
        return list(await asyncio.gather(*coros))


# ── module-level singleton ──────────────────────────────────────────────────

tool_registry = ToolRegistry()
