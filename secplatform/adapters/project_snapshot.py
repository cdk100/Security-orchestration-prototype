from __future__ import annotations

import os
import shlex
import tarfile
from dataclasses import dataclass
from pathlib import Path

from ..models import ExecutionContext
from .ssh_helper import SshCommandRunner


@dataclass(frozen=True)
class RemoteProjectSnapshot:
    local_project_directory: Path
    local_archive: Path
    remote_archive: str
    remote_workspace: str
    remote_source_directory: str


def upload_local_project_snapshot(
    execution_context: ExecutionContext,
    ssh_runner: SshCommandRunner,
    workspace_prefix: str,
) -> RemoteProjectSnapshot:
    local_project_directory = resolve_local_project_directory(execution_context)
    local_archive = execution_context.run_dir / f"{workspace_prefix}-source.tar.gz"
    remote_archive = f"{remote_temp_directory()}/{workspace_prefix}-source.tar.gz"
    remote_workspace = create_remote_workspace(ssh_runner, workspace_prefix)
    remote_source_directory = f"{remote_workspace}/source"

    create_project_archive(local_project_directory, local_archive)
    ssh_runner.copy_file_to_remote(local_archive, remote_archive, timeout_seconds=120)
    extract_archive_on_kali(ssh_runner, remote_archive, remote_workspace)

    return RemoteProjectSnapshot(
        local_project_directory=local_project_directory,
        local_archive=local_archive,
        remote_archive=remote_archive,
        remote_workspace=remote_workspace,
        remote_source_directory=remote_source_directory,
    )


def cleanup_remote_project_snapshot(ssh_runner: SshCommandRunner, snapshot: RemoteProjectSnapshot) -> None:
    snapshot.local_archive.unlink(missing_ok=True)
    ssh_runner.run(f"rm -rf {shlex.quote(snapshot.remote_workspace)} {shlex.quote(snapshot.remote_archive)}")


def resolve_local_project_directory(execution_context: ExecutionContext) -> Path:
    if execution_context.workflow.project.source != "local":
        raise ValueError("This adapter currently supports local project targets only.")
    return Path(execution_context.workflow.project.location).resolve()


def create_project_archive(local_project_directory: Path, local_archive: Path) -> None:
    excluded_directory_names = {".git", ".agents", ".codex", "__pycache__", "runs"}
    with tarfile.open(local_archive, "w:gz") as archive:
        for project_path in local_project_directory.rglob("*"):
            relative_project_path = project_path.relative_to(local_project_directory)
            if any(path_part in excluded_directory_names for path_part in relative_project_path.parts):
                continue
            if project_path.is_file() and project_path.suffix != ".pyc":
                archive.add(project_path, arcname=Path("source") / relative_project_path)


def create_remote_workspace(ssh_runner: SshCommandRunner, workspace_prefix: str) -> str:
    workspace_template = f"{remote_temp_directory()}/{workspace_prefix}-XXXXXX"
    workspace_result = ssh_runner.run(f"mktemp -d {shlex.quote(workspace_template)}")
    if workspace_result.exit_code != 0:
        raise ValueError(f"Could not create Kali workspace: {workspace_result.stderr.strip()}")
    return workspace_result.stdout.strip()


def extract_archive_on_kali(ssh_runner: SshCommandRunner, remote_archive: str, remote_workspace: str) -> None:
    extract_result = ssh_runner.run(f"tar -xzf {shlex.quote(remote_archive)} -C {shlex.quote(remote_workspace)}")
    if extract_result.exit_code != 0:
        raise ValueError(f"Could not extract project archive on Kali: {extract_result.stderr.strip()}")


def remote_temp_directory() -> str:
    return os.environ.get("SECPLATFORM_REMOTE_TMP", "/tmp").rstrip("/") or "/tmp"
