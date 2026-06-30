from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SshConnection:
    host: str
    username: str
    password_environment_variable: str
    port: int = 22


@dataclass(frozen=True)
class RemoteCommandResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str


class SshCommandRunner:
    def __init__(self, connection: SshConnection, timeout_seconds: int = 60) -> None:
        self.connection = connection
        self.timeout_seconds = timeout_seconds
        self.ssh_executable = self._find_windows_openssh_executable("ssh.exe") or shutil.which("ssh")
        self.scp_executable = self._find_windows_openssh_executable("scp.exe") or shutil.which("scp")
        if self.ssh_executable is None:
            raise ValueError("Could not find an ssh executable.")
        if self.scp_executable is None:
            raise ValueError("Could not find an scp executable.")

    def run(self, remote_command: str, timeout_seconds: int | None = None) -> RemoteCommandResult:
        ssh_command = [
            self.ssh_executable,
            *self._ssh_options(),
            self._remote_login(),
            remote_command,
        ]
        completed_command = self._run_process(ssh_command, timeout_seconds or self.timeout_seconds)
        return RemoteCommandResult(
            command=remote_command,
            exit_code=completed_command.returncode,
            stdout=completed_command.stdout,
            stderr=completed_command.stderr,
        )

    def copy_file_to_remote(self, local_file: Path, remote_file: str, timeout_seconds: int | None = None) -> None:
        scp_command = [
            self.scp_executable,
            *self._scp_options(),
            str(local_file),
            f"{self._remote_login()}:{remote_file}",
        ]
        completed_command = self._run_process(scp_command, timeout_seconds or self.timeout_seconds)
        if completed_command.returncode != 0:
            raise ValueError(f"Failed to copy {local_file} to Kali: {completed_command.stderr.strip()}")

    def _run_process(self, command_arguments: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
        password = os.environ.get(self.connection.password_environment_variable)
        if not password:
            raise ValueError(
                f"Missing SSH password environment variable: {self.connection.password_environment_variable}."
            )

        with tempfile.TemporaryDirectory(prefix="secplatform-ssh-") as askpass_directory:
            askpass_script = self._write_askpass_script(Path(askpass_directory))
            process_environment = os.environ.copy()
            process_environment["SSH_ASKPASS"] = str(askpass_script)
            process_environment["SSH_ASKPASS_REQUIRE"] = "force"
            process_environment["DISPLAY"] = process_environment.get("DISPLAY", "secplatform")

            return subprocess.run(
                command_arguments,
                capture_output=True,
                check=False,
                encoding="utf-8",
                env=process_environment,
                errors="replace",
                timeout=timeout_seconds,
            )

    def _write_askpass_script(self, askpass_directory: Path) -> Path:
        if os.name == "nt":
            askpass_script = askpass_directory / "askpass.cmd"
            askpass_script.write_text(
                f"@echo off\n"
                f"echo %{self.connection.password_environment_variable}%\n",
                encoding="utf-8",
            )
            return askpass_script

        askpass_script = askpass_directory / "askpass.sh"
        askpass_script.write_text(
            f"#!/bin/sh\n"
            f"printf '%s\\n' \"${self.connection.password_environment_variable}\"\n",
            encoding="utf-8",
        )
        askpass_script.chmod(0o700)
        return askpass_script

    def _ssh_options(self) -> list[str]:
        return [
            "-p",
            str(self.connection.port),
            "-o",
            "BatchMode=no",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=15",
        ]

    def _scp_options(self) -> list[str]:
        return [
            "-P",
            str(self.connection.port),
            "-o",
            "BatchMode=no",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=15",
        ]

    def _remote_login(self) -> str:
        return f"{self.connection.username}@{self.connection.host}"

    @staticmethod
    def _find_windows_openssh_executable(executable_name: str) -> str | None:
        windows_directory = os.environ.get("WINDIR")
        if not windows_directory:
            return None
        candidate_executable = Path(windows_directory) / "System32" / "OpenSSH" / executable_name
        if candidate_executable.exists():
            return str(candidate_executable)
        return None
