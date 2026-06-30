from __future__ import annotations

from typing import Protocol

from ..models import AdapterResult, ExecutionContext, WorkflowStep


class ToolAdapter(Protocol):
    id: str
    capabilities: tuple[str, ...]

    def execute(self, step: WorkflowStep, execution_context: ExecutionContext) -> AdapterResult:
        ...
