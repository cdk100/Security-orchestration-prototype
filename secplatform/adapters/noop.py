from __future__ import annotations

from dataclasses import asdict

from ..models import AdapterResult, ExecutionContext, WorkflowStep


class NoOpAdapter:
    """Built-in adapter for validating the orchestration flow without tools."""

    id = "noop"
    capabilities = ("placeholder", "manual")

    def execute(self, step: WorkflowStep, execution_context: ExecutionContext) -> AdapterResult:
        message = str(step.parameters.get("message", "No external tool configured for this step."))
        return AdapterResult(
            status="passed",
            raw_output={
                "adapter": self.id,
                "capability": step.capability,
                "message": message,
                "project": asdict(execution_context.workflow.project),
            },
            metadata={
                "external_tool_invoked": False,
                "purpose": "Exercise orchestration, evidence capture, and reporting boundaries.",
            },
        )
