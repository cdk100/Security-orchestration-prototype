from __future__ import annotations

from ..models import AdapterResult, Finding, ToolExecution, WorkflowStep


class DefaultFindingNormalizer:
    """Fallback normalizer for adapters that already return common findings."""

    id = "default"
    adapter_ids = ("*",)
    capabilities = ("*",)

    def normalise(
        self,
        step: WorkflowStep,
        execution: ToolExecution,
        adapter_result: AdapterResult,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for finding_index, adapter_finding_json in enumerate(adapter_result.findings, start=1):
            if not isinstance(adapter_finding_json, dict):
                continue
            title = str(adapter_finding_json.get("title", f"Finding from {step.name}"))
            severity = str(adapter_finding_json.get("severity", "info")).lower()
            description = str(adapter_finding_json.get("description", ""))
            finding_id = str(adapter_finding_json.get("id", f"{execution.id}-finding-{finding_index}"))
            requirement_ids = adapter_finding_json.get("requirement_ids", step.requirement_ids)
            if not isinstance(requirement_ids, list) or any(
                not isinstance(requirement_id, str) for requirement_id in requirement_ids
            ):
                requirement_ids = step.requirement_ids

            findings.append(
                Finding(
                    id=finding_id,
                    title=title,
                    severity=severity,
                    description=description,
                    requirement_ids=requirement_ids,
                    step_id=step.id,
                    execution_id=execution.id,
                    evidence_file=execution.evidence_file,
                    mitigation=step.mitigation,
                )
            )
        return findings
