from __future__ import annotations

from ..models import AdapterResult, Finding, ToolExecution, WorkflowStep


class SemgrepNormalizer:
    id = "semgrep"
    adapter_ids = ("semgrep",)
    capabilities = ("static-analysis", "sast")

    def normalise(
        self,
        step: WorkflowStep,
        execution: ToolExecution,
        adapter_result: AdapterResult,
    ) -> list[Finding]:
        semgrep_report = adapter_result.raw_output.get("semgrep_report", {})
        if not isinstance(semgrep_report, dict):
            return []

        findings: list[Finding] = []
        for finding_index, semgrep_result in enumerate(semgrep_report.get("results", []), start=1):
            if not isinstance(semgrep_result, dict):
                continue
            extra = semgrep_result.get("extra", {})
            if not isinstance(extra, dict):
                extra = {}
            check_id = str(semgrep_result.get("check_id", f"semgrep-{finding_index}"))
            path = str(semgrep_result.get("path", "unknown file"))
            start = semgrep_result.get("start", {})
            line = start.get("line", "unknown line") if isinstance(start, dict) else "unknown line"
            severity = str(extra.get("severity", "info")).lower()
            message = str(extra.get("message", "Semgrep finding."))

            findings.append(
                Finding(
                    id=f"{execution.id}-{check_id}-{path}-{line}",
                    title=f"Semgrep finding: {check_id}",
                    severity=severity,
                    description=f"{message} Location: {path}:{line}.",
                    requirement_ids=step.requirement_ids,
                    step_id=step.id,
                    execution_id=execution.id,
                    evidence_file=execution.evidence_file,
                    mitigation=step.mitigation,
                )
            )
        return findings
