from __future__ import annotations

from ..models import AdapterResult, Finding, ToolExecution, WorkflowStep


class TrivyNormalizer:
    id = "trivy"
    adapter_ids = ("trivy",)
    capabilities = ("dependency-vulnerability-scan", "filesystem-security-scan")

    def normalise(
        self,
        step: WorkflowStep,
        execution: ToolExecution,
        adapter_result: AdapterResult,
    ) -> list[Finding]:
        trivy_report = adapter_result.raw_output.get("trivy_report", {})
        if not isinstance(trivy_report, dict):
            return []

        findings: list[Finding] = []
        for scan_result in trivy_report.get("Results", []):
            if not isinstance(scan_result, dict):
                continue
            target = str(scan_result.get("Target", "unknown target"))
            findings.extend(self._normalise_vulnerabilities(step, execution, target, scan_result))
            findings.extend(self._normalise_misconfigurations(step, execution, target, scan_result))
            findings.extend(self._normalise_secrets(step, execution, target, scan_result))
        return findings

    @staticmethod
    def _normalise_vulnerabilities(
        step: WorkflowStep,
        execution: ToolExecution,
        target: str,
        scan_result: dict,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for vulnerability in scan_result.get("Vulnerabilities", []):
            if not isinstance(vulnerability, dict):
                continue
            vulnerability_id = str(vulnerability.get("VulnerabilityID", "unknown-vulnerability"))
            package_name = str(vulnerability.get("PkgName", "unknown package"))
            severity = str(vulnerability.get("Severity", "unknown")).lower()
            title = str(vulnerability.get("Title", vulnerability_id))
            findings.append(
                Finding(
                    id=f"{execution.id}-{vulnerability_id}-{package_name}",
                    title=f"Trivy vulnerability: {title}",
                    severity=severity,
                    description=f"{vulnerability_id} in {package_name} for {target}.",
                    requirement_ids=step.requirement_ids,
                    step_id=step.id,
                    execution_id=execution.id,
                    evidence_file=execution.evidence_file,
                    mitigation=step.mitigation,
                )
            )
        return findings

    @staticmethod
    def _normalise_misconfigurations(
        step: WorkflowStep,
        execution: ToolExecution,
        target: str,
        scan_result: dict,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for misconfiguration in scan_result.get("Misconfigurations", []):
            if not isinstance(misconfiguration, dict):
                continue
            check_id = str(misconfiguration.get("ID", "unknown-misconfiguration"))
            severity = str(misconfiguration.get("Severity", "unknown")).lower()
            title = str(misconfiguration.get("Title", check_id))
            message = str(misconfiguration.get("Message", "Misconfiguration detected."))
            findings.append(
                Finding(
                    id=f"{execution.id}-{check_id}",
                    title=f"Trivy misconfiguration: {title}",
                    severity=severity,
                    description=f"{message} Target: {target}.",
                    requirement_ids=step.requirement_ids,
                    step_id=step.id,
                    execution_id=execution.id,
                    evidence_file=execution.evidence_file,
                    mitigation=step.mitigation,
                )
            )
        return findings

    @staticmethod
    def _normalise_secrets(
        step: WorkflowStep,
        execution: ToolExecution,
        target: str,
        scan_result: dict,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for secret in scan_result.get("Secrets", []):
            if not isinstance(secret, dict):
                continue
            rule_id = str(secret.get("RuleID", "unknown-secret-rule"))
            severity = str(secret.get("Severity", "high")).lower()
            title = str(secret.get("Title", rule_id))
            findings.append(
                Finding(
                    id=f"{execution.id}-{rule_id}-{target}",
                    title=f"Trivy secret: {title}",
                    severity=severity,
                    description=f"Potential secret detected in {target}.",
                    requirement_ids=step.requirement_ids,
                    step_id=step.id,
                    execution_id=execution.id,
                    evidence_file=execution.evidence_file,
                    mitigation=step.mitigation,
                )
            )
        return findings
