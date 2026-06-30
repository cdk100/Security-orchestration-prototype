from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path

from .adapters import AdapterRegistry, ToolAdapter
from .models import AdapterResult, ExecutionContext, Finding, RunResult, ToolExecution, WorkflowDefinition, WorkflowStep
from .normalizers import NormalizerRegistry
from .reporting import XmlReportGenerator
from .repositories import EvidenceRepository


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def safe_id(identifier: str) -> str:
    allowed = []
    for char in identifier.lower():
        if char.isalnum():
            allowed.append(char)
        elif char in {"-", "_", "."}:
            allowed.append(char)
        else:
            allowed.append("-")
    return "".join(allowed).strip("-") or "workflow"


class WorkflowOrchestrator:
    """Core platform layer coordinator."""

    def __init__(
        self,
        registry: AdapterRegistry,
        normalizer_registry: NormalizerRegistry,
        evidence_repository: EvidenceRepository,
        report_generator: XmlReportGenerator,
    ) -> None:
        self.registry = registry
        self.normalizer_registry = normalizer_registry
        self.evidence_repository = evidence_repository
        self.report_generator = report_generator

    def run(self, workflow: WorkflowDefinition, workflow_file: Path) -> RunResult:
        started_at = utc_now()
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        run_id = f"{safe_id(workflow.id)}-{timestamp}-{uuid.uuid4().hex[:6]}"
        execution_context = self.evidence_repository.create_context(run_id, workflow)
        executions: list[ToolExecution] = []
        findings: list[Finding] = []

        self.evidence_repository.save_workflow_snapshot(execution_context)

        for step in workflow.steps:
            adapter = self.registry.select(step)
            execution, step_findings = self._execute_step(step, adapter, execution_context)
            executions.append(execution)
            findings.extend(step_findings)

        ended_at = utc_now()
        failed = any(execution.status == "failed" for execution in executions)
        if failed:
            status = "failed"
        elif findings:
            status = "completed_with_findings"
        else:
            status = "passed"

        run_result = RunResult(
            run_id=run_id,
            workflow_id=workflow.id,
            workflow_name=workflow.name,
            workflow_version=workflow.version,
            project=workflow.project,
            started_at=started_at,
            ended_at=ended_at,
            status=status,
            workflow_file=str(workflow_file),
            executions=executions,
            findings=findings,
        )

        report_path = self.report_generator.write(execution_context.run_dir, run_result, workflow)
        run_result.report_file = report_path.relative_to(execution_context.run_dir).as_posix()
        self.evidence_repository.save_run_result(execution_context, run_result)
        return run_result

    def _execute_step(
        self, step: WorkflowStep, adapter: ToolAdapter, execution_context: ExecutionContext
    ) -> tuple[ToolExecution, list[Finding]]:
        started_at = utc_now()
        execution_id = f"{safe_id(step.id)}-{uuid.uuid4().hex[:8]}"

        try:
            adapter_result = adapter.execute(step, execution_context)
        except Exception as exc:
            adapter_result = AdapterResult(
                status="failed",
                exit_code=None,
                raw_output={"error": str(exc)},
                metadata={"exception_type": exc.__class__.__name__},
            )

        ended_at = utc_now()
        evidence_payload = {
            "execution_id": execution_id,
            "step_id": step.id,
            "adapter_id": adapter.id,
            "capability": step.capability,
            "started_at": started_at,
            "ended_at": ended_at,
            "status": adapter_result.status,
            "exit_code": adapter_result.exit_code,
            "metadata": adapter_result.metadata,
            "raw_output": adapter_result.raw_output,
        }
        evidence_file = self.evidence_repository.save_evidence(execution_context, execution_id, evidence_payload)

        execution = ToolExecution(
            id=execution_id,
            step_id=step.id,
            adapter_id=adapter.id,
            capability=step.capability,
            status=adapter_result.status,
            started_at=started_at,
            ended_at=ended_at,
            exit_code=adapter_result.exit_code,
            evidence_file=evidence_file,
            metadata=adapter_result.metadata,
        )
        findings = self.normalizer_registry.normalise(step, execution, adapter_result)
        return execution, findings
