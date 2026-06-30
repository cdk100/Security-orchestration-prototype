from __future__ import annotations

from ..models import AdapterResult, Finding, ToolExecution, WorkflowStep


class GitleaksNormalizer:
    id = "gitleaks"
    adapter_ids = ("gitleaks",)
    capabilities = ("secret-detection",)

    def normalise(
        self,
        step: WorkflowStep,
        execution: ToolExecution,
        adapter_result: AdapterResult,
    ) -> list[Finding]:
        gitleaks_report = adapter_result.raw_output.get("gitleaks_report", [])
        if not isinstance(gitleaks_report, list):
            return []

        findings: list[Finding] = []
        for finding_index, gitleaks_finding in enumerate(gitleaks_report, start=1):
            if not isinstance(gitleaks_finding, dict):
                continue

            rule_id = str(gitleaks_finding.get("RuleID", "unknown-rule"))
            description = str(gitleaks_finding.get("Description", "Potential secret detected by Gitleaks."))
            file_path = str(gitleaks_finding.get("File", "unknown file"))
            start_line = str(gitleaks_finding.get("StartLine", "unknown line"))
            finding_fingerprint = str(
                gitleaks_finding.get("Fingerprint", f"{execution.id}-gitleaks-{finding_index}")
            )

            findings.append(
                Finding(
                    id=finding_fingerprint,
                    title=f"Gitleaks finding: {rule_id}",
                    severity="high",
                    description=f"{description} Location: {file_path}:{start_line}.",
                    requirement_ids=step.requirement_ids,
                    step_id=step.id,
                    execution_id=execution.id,
                    evidence_file=execution.evidence_file,
                    mitigation=step.mitigation,
                )
            )

        return findings
