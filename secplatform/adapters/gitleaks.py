from __future__ import annotations

import json
import shlex

from ..models import AdapterResult, ExecutionContext, WorkflowStep
from .parameters import read_boolean_parameter, read_integer_parameter, read_optional_string_parameter, read_ssh_connection
from .project_snapshot import cleanup_remote_project_snapshot, upload_local_project_snapshot
from .ssh_helper import RemoteCommandResult, SshCommandRunner


class GitleaksAdapter:
    id = "gitleaks"
    capabilities = ("secret-detection",)

    def execute(self, step: WorkflowStep, execution_context: ExecutionContext) -> AdapterResult:
        ssh_runner = SshCommandRunner(
            connection=read_ssh_connection(step),
            timeout_seconds=read_integer_parameter(step, "timeout_seconds", 120),
        )
        project_snapshot = upload_local_project_snapshot(execution_context, ssh_runner, "secplatform-gitleaks")

        try:
            gitleaks_result = self._run_gitleaks(ssh_runner, project_snapshot.remote_workspace, step)
            report_result = ssh_runner.run(f"cat {shlex.quote(project_snapshot.remote_workspace)}/gitleaks-report.json")
            gitleaks_report = self._parse_gitleaks_report(report_result)
        finally:
            cleanup_remote_project_snapshot(ssh_runner, project_snapshot)

        findings_detected = bool(gitleaks_report)
        command_failed = gitleaks_result.exit_code not in {0, 1} or (
            gitleaks_result.exit_code == 1 and not findings_detected
        )
        status = "failed" if command_failed else "completed_with_findings" if findings_detected else "passed"

        return AdapterResult(
            status=status,
            exit_code=gitleaks_result.exit_code,
            raw_output={
                "tool": self.id,
                "remote_host": step.parameters.get("host"),
                "local_project_directory": str(project_snapshot.local_project_directory),
                "remote_workspace": project_snapshot.remote_workspace,
                "command": gitleaks_result.command,
                "stdout": gitleaks_result.stdout,
                "stderr": gitleaks_result.stderr,
                "gitleaks_report": gitleaks_report,
            },
            metadata={
                "external_tool_invoked": True,
                "execution_location": "kali-over-ssh",
                "report_format": "json",
            },
        )

    def _run_gitleaks(
        self,
        ssh_runner: SshCommandRunner,
        remote_workspace: str,
        step: WorkflowStep,
    ) -> RemoteCommandResult:
        remote_source_directory = f"{remote_workspace}/source"
        remote_report_file = f"{remote_workspace}/gitleaks-report.json"
        redact_argument = "--redact" if read_boolean_parameter(step, "redact", True) else ""
        gitleaks_executable = read_optional_string_parameter(step, "gitleaks_executable", "gitleaks")
        gitleaks_command = " ".join(
            command_part
            for command_part in [
                shlex.quote(gitleaks_executable),
                "detect",
                "--source",
                shlex.quote(remote_source_directory),
                "--report-format",
                "json",
                "--report-path",
                shlex.quote(remote_report_file),
                "--no-banner",
                "--no-color",
                "--no-git",
                redact_argument,
            ]
            if command_part
        )
        return ssh_runner.run(gitleaks_command, timeout_seconds=read_integer_parameter(step, "timeout_seconds", 120))

    @staticmethod
    def _parse_gitleaks_report(report_result: RemoteCommandResult) -> list[dict]:
        if report_result.exit_code != 0 or not report_result.stdout.strip():
            return []
        parsed_report = json.loads(report_result.stdout)
        if not isinstance(parsed_report, list):
            return []
        return [finding_json for finding_json in parsed_report if isinstance(finding_json, dict)]
