from __future__ import annotations

import json
import shlex

from ..models import AdapterResult, ExecutionContext, WorkflowStep
from .parameters import read_integer_parameter, read_optional_string_parameter, read_ssh_connection, read_string_parameter
from .project_snapshot import create_remote_workspace
from .ssh_helper import RemoteCommandResult, SshCommandRunner


class ZapAdapter:
    id = "owasp-zap"
    capabilities = ("dynamic-application-security-test", "dast")

    def execute(self, step: WorkflowStep, execution_context: ExecutionContext) -> AdapterResult:
        ssh_runner = SshCommandRunner(
            connection=read_ssh_connection(step),
            timeout_seconds=read_integer_parameter(step, "timeout_seconds", 600),
        )
        remote_workspace = create_remote_workspace(ssh_runner, "secplatform-zap")

        try:
            zap_result = self._run_zap(ssh_runner, remote_workspace, step)
            report_result = ssh_runner.run(f"cat {shlex.quote(remote_workspace)}/zap-report.json")
            report_available = report_result.exit_code == 0 and bool(report_result.stdout.strip())
            zap_report = self._parse_zap_report(report_result)
        finally:
            ssh_runner.run(f"rm -rf {shlex.quote(remote_workspace)}")

        findings_detected = self._has_findings(zap_report)
        command_failed = zap_result.exit_code not in {0, 1, 2} or not report_available
        status = "failed" if command_failed else "completed_with_findings" if findings_detected else "passed"

        return AdapterResult(
            status=status,
            exit_code=zap_result.exit_code,
            raw_output={
                "tool": self.id,
                "remote_host": step.parameters.get("host"),
                "target_url": read_string_parameter(step, "target_url"),
                "remote_workspace": remote_workspace,
                "command": zap_result.command,
                "stdout": zap_result.stdout,
                "stderr": zap_result.stderr,
                "report_read_exit_code": report_result.exit_code,
                "report_read_stderr": report_result.stderr,
                "zap_report": zap_report,
            },
            metadata={
                "external_tool_invoked": True,
                "execution_location": "kali-over-ssh",
                "report_format": "json",
            },
        )

    def _run_zap(
        self,
        ssh_runner: SshCommandRunner,
        remote_workspace: str,
        step: WorkflowStep,
    ) -> RemoteCommandResult:
        remote_report_file = f"{remote_workspace}/zap-report.json"
        zap_executable = read_optional_string_parameter(step, "zap_executable", "zaproxy")
        target_url = read_string_parameter(step, "target_url")
        zap_proxy_port = read_integer_parameter(step, "zap_proxy_port", 8090)
        zap_command = " ".join(
            [
                shlex.quote(zap_executable),
                "-cmd",
                "-silent",
                "-notel",
                "-port",
                str(zap_proxy_port),
                "-quickurl",
                shlex.quote(target_url),
                "-quickout",
                shlex.quote(remote_report_file),
            ]
        )
        return ssh_runner.run(zap_command, timeout_seconds=read_integer_parameter(step, "timeout_seconds", 600))

    @staticmethod
    def _parse_zap_report(report_result: RemoteCommandResult) -> dict:
        if report_result.exit_code != 0 or not report_result.stdout.strip():
            return {}
        parsed_report = json.loads(report_result.stdout)
        if not isinstance(parsed_report, dict):
            return {}
        return parsed_report

    @staticmethod
    def _has_findings(zap_report: dict) -> bool:
        for site in zap_report.get("site", []):
            if not isinstance(site, dict):
                continue
            alerts = site.get("alerts", [])
            if isinstance(alerts, list) and alerts:
                return True
        return False
