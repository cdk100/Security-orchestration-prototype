from __future__ import annotations

import json
import os
import re
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .models import ExecutionContext, JsonObject, RunResult, WorkflowDefinition


ENVIRONMENT_PLACEHOLDER_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::([^}]*))?\}")


def read_json(path: Path) -> JsonObject:
    try:
        with path.open("r", encoding="utf-8") as handle:
            decoded_json = json.load(handle)
    except FileNotFoundError as exc:
        raise ValueError(f"File not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc

    if not isinstance(decoded_json, dict):
        raise ValueError("Workflow file must contain a JSON object at the root.")
    return decoded_json


def write_json(path: Path, json_content: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(json_content, handle, indent=2, sort_keys=True)
        handle.write("\n")


def portable_relative_path(path: Path, base: Path) -> str:
    return path.relative_to(base).as_posix()


def resolve_environment_placeholders(json_content: Any, source_name: str) -> Any:
    if isinstance(json_content, dict):
        return {
            key: resolve_environment_placeholders(field_value, source_name)
            for key, field_value in json_content.items()
        }
    if isinstance(json_content, list):
        return [resolve_environment_placeholders(list_entry, source_name) for list_entry in json_content]
    if isinstance(json_content, str):
        return ENVIRONMENT_PLACEHOLDER_PATTERN.sub(
            lambda placeholder_match: _read_environment_placeholder(placeholder_match, source_name),
            json_content,
        )
    return json_content


def _read_environment_placeholder(placeholder_match: re.Match[str], source_name: str) -> str:
    environment_variable_name = placeholder_match.group(1)
    default_value = placeholder_match.group(2)
    environment_value = os.environ.get(environment_variable_name)
    if environment_value is not None:
        return environment_value
    if default_value is not None:
        return default_value
    raise ValueError(
        f"Missing environment variable {environment_variable_name} referenced in {source_name}."
    )


class WorkflowRepository:
    """Requirements and workflow repository."""

    def load(self, path: Path) -> WorkflowDefinition:
        workflow_json = resolve_environment_placeholders(read_json(path), str(path))
        self._merge_external_requirements(workflow_json, path.parent)
        return WorkflowDefinition.from_json(workflow_json)

    def _merge_external_requirements(self, workflow_json: JsonObject, base_dir: Path) -> None:
        requirements_file = workflow_json.get("requirements_file")
        if requirements_file is None:
            return
        if not isinstance(requirements_file, str) or not requirements_file.strip():
            raise ValueError("workflow.requirements_file must be a non-empty string when present.")

        requirements_path = Path(requirements_file)
        if not requirements_path.is_absolute():
            requirements_path = base_dir / requirements_path

        external_json = resolve_environment_placeholders(read_json(requirements_path), str(requirements_path))
        external_requirements = external_json.get("requirements", external_json)
        if not isinstance(external_requirements, list):
            raise ValueError("External requirements file must contain a list or an object with a requirements list.")

        inline_requirements = workflow_json.get("requirements", [])
        if not isinstance(inline_requirements, list):
            raise ValueError("workflow.requirements must be a list when present.")
        workflow_json["requirements"] = [*external_requirements, *inline_requirements]


class EvidenceRepository:
    """Evidence and report repository for workflow execution artifacts."""

    def __init__(self, output_root: Path) -> None:
        self.output_root = output_root

    def create_context(self, run_id: str, workflow: WorkflowDefinition) -> ExecutionContext:
        run_dir = self.output_root / run_id
        evidence_dir = run_dir / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=False)
        return ExecutionContext(run_id=run_id, workflow=workflow, run_dir=run_dir, evidence_dir=evidence_dir)

    def save_workflow_snapshot(self, execution_context: ExecutionContext) -> None:
        write_json(execution_context.run_dir / "workflow.snapshot.json", execution_context.workflow.raw_definition)

    def save_evidence(self, execution_context: ExecutionContext, execution_id: str, evidence_json: JsonObject) -> str:
        evidence_file = execution_context.evidence_dir / f"{execution_id}.json"
        write_json(evidence_file, evidence_json)
        return portable_relative_path(evidence_file, execution_context.run_dir)

    def save_run_result(self, execution_context: ExecutionContext, run_result: RunResult) -> None:
        write_json(execution_context.run_dir / "run.json", asdict(run_result))
