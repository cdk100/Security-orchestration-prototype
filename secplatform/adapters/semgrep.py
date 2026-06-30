from __future__ import annotations

import json
import shlex

from ..models import AdapterResult, ExecutionContext, WorkflowStep
from .parameters import read_boolean_parameter, read_integer_parameter, read_optional_string_parameter, read_ssh_connection
from .project_snapshot import cleanup_remote_project_snapshot, upload_local_project_snapshot
from .ssh_helper import RemoteCommandResult, SshCommandRunner


class SemgrepAdapter:
    id = "semgrep"
    capabilities = ("static-analysis", "sast")

    def execute(self, step: WorkflowStep, execution_context: ExecutionContext) -> AdapterResult:
        ssh_runner = SshCommandRunner(
            connection=read_ssh_connection(step),
            timeout_seconds=read_integer_parameter(step, "timeout_seconds", 300),
        )
        project_snapshot = upload_local_project_snapshot(execution_context, ssh_runner, "secplatform-semgrep")

        try:
            semgrep_result = self._run_semgrep(ssh_runner, project_snapshot.remote_source_directory, step)
            semgrep_report = self._parse_semgrep_report(semgrep_result)
        finally:
            cleanup_remote_project_snapshot(ssh_runner, project_snapshot)

        findings_detected = bool(semgrep_report.get("results", []))
        errors_detected = bool(semgrep_report.get("errors", []))
        command_failed = semgrep_result.exit_code not in {0, 1} or (errors_detected and not findings_detected)
        status = "failed" if command_failed else "completed_with_findings" if findings_detected else "passed"

        return AdapterResult(
            status=status,
            exit_code=semgrep_result.exit_code,
            raw_output={
                "tool": self.id,
                "remote_host": step.parameters.get("host"),
                "local_project_directory": str(project_snapshot.local_project_directory),
                "remote_workspace": project_snapshot.remote_workspace,
                "command": semgrep_result.command,
                "stdout": semgrep_result.stdout,
                "stderr": semgrep_result.stderr,
                "semgrep_report": semgrep_report,
            },
            metadata={
                "external_tool_invoked": True,
                "execution_location": "kali-over-ssh",
                "report_format": "json",
            },
        )

    def _run_semgrep(
        self,
        ssh_runner: SshCommandRunner,
        remote_source_directory: str,
        step: WorkflowStep,
    ) -> RemoteCommandResult:
        semgrep_executable = read_optional_string_parameter(step, "semgrep_executable", "semgrep")
        semgrep_config = read_optional_string_parameter(step, "config", "auto")
        if read_boolean_parameter(step, "config_from_project", False):
            semgrep_config = f"{remote_source_directory}/{semgrep_config.lstrip('./')}"
        semgrep_command = " ".join(
            [
                shlex.quote(semgrep_executable),
                "scan",
                "--config",
                shlex.quote(semgrep_config),
                "--json",
                "--quiet",
                "--metrics",
                "off",
                shlex.quote(remote_source_directory),
            ]
        )
        return ssh_runner.run(semgrep_command, timeout_seconds=read_integer_parameter(step, "timeout_seconds", 300))

    @staticmethod
    def _parse_semgrep_report(semgrep_result: RemoteCommandResult) -> dict:
        if not semgrep_result.stdout.strip():
            return {}
        parsed_report = json.loads(semgrep_result.stdout)
        if not isinstance(parsed_report, dict):
            return {}
        return parsed_report
