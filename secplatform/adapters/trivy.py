from __future__ import annotations

import json
import shlex

from ..models import AdapterResult, ExecutionContext, WorkflowStep
from .parameters import read_integer_parameter, read_optional_string_parameter, read_ssh_connection
from .project_snapshot import cleanup_remote_project_snapshot, upload_local_project_snapshot
from .ssh_helper import RemoteCommandResult, SshCommandRunner


class TrivyAdapter:
    id = "trivy"
    capabilities = ("dependency-vulnerability-scan", "filesystem-security-scan")

    def execute(self, step: WorkflowStep, execution_context: ExecutionContext) -> AdapterResult:
        ssh_runner = SshCommandRunner(
            connection=read_ssh_connection(step),
            timeout_seconds=read_integer_parameter(step, "timeout_seconds", 300),
        )
        project_snapshot = upload_local_project_snapshot(execution_context, ssh_runner, "secplatform-trivy")

        try:
            trivy_result = self._run_trivy(ssh_runner, project_snapshot.remote_source_directory, step)
            report_result = ssh_runner.run(f"cat {shlex.quote(project_snapshot.remote_workspace)}/trivy-report.json")
            trivy_report = self._parse_trivy_report(report_result)
        finally:
            cleanup_remote_project_snapshot(ssh_runner, project_snapshot)

        findings_detected = self._has_findings(trivy_report)
        command_failed = trivy_result.exit_code not in {0, 1}
        status = "failed" if command_failed else "completed_with_findings" if findings_detected else "passed"

        return AdapterResult(
            status=status,
            exit_code=trivy_result.exit_code,
            raw_output={
                "tool": self.id,
                "remote_host": step.parameters.get("host"),
                "local_project_directory": str(project_snapshot.local_project_directory),
                "remote_workspace": project_snapshot.remote_workspace,
                "command": trivy_result.command,
                "stdout": trivy_result.stdout,
                "stderr": trivy_result.stderr,
                "trivy_report": trivy_report,
            },
            metadata={
                "external_tool_invoked": True,
                "execution_location": "kali-over-ssh",
                "report_format": "json",
            },
        )

    def _run_trivy(
        self,
        ssh_runner: SshCommandRunner,
        remote_source_directory: str,
        step: WorkflowStep,
    ) -> RemoteCommandResult:
        remote_report_file = f"{remote_source_directory.rsplit('/', 1)[0]}/trivy-report.json"
        scanners = read_optional_string_parameter(step, "scanners", "vuln,secret,misconfig")
        trivy_executable = read_optional_string_parameter(step, "trivy_executable", "trivy")
        trivy_command = " ".join(
            [
                shlex.quote(trivy_executable),
                "fs",
                "--format",
                "json",
                "--quiet",
                "--scanners",
                shlex.quote(scanners),
                "--timeout",
                shlex.quote(read_optional_string_parameter(step, "trivy_timeout", "5m")),
                "--output",
                shlex.quote(remote_report_file),
                shlex.quote(remote_source_directory),
            ]
        )
        return ssh_runner.run(trivy_command, timeout_seconds=read_integer_parameter(step, "timeout_seconds", 300))

    @staticmethod
    def _parse_trivy_report(report_result: RemoteCommandResult) -> dict:
        if report_result.exit_code != 0 or not report_result.stdout.strip():
            return {}
        parsed_report = json.loads(report_result.stdout)
        if not isinstance(parsed_report, dict):
            return {}
        return parsed_report

    @staticmethod
    def _has_findings(trivy_report: dict) -> bool:
        for scan_result in trivy_report.get("Results", []):
            if not isinstance(scan_result, dict):
                continue
            for finding_key in ("Vulnerabilities", "Misconfigurations", "Secrets"):
                findings = scan_result.get(finding_key, [])
                if isinstance(findings, list) and findings:
                    return True
        return False
