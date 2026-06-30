from __future__ import annotations

from typing import Protocol

from ..models import AdapterResult, Finding, ToolExecution, WorkflowStep


class ResultNormalizer(Protocol):
    id: str
    adapter_ids: tuple[str, ...]
    capabilities: tuple[str, ...]

    def normalise(
        self,
        step: WorkflowStep,
        execution: ToolExecution,
        adapter_result: AdapterResult,
    ) -> list[Finding]:
        ...
