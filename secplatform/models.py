from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


JsonObject = dict[str, Any]


def require_string_field(json_object: JsonObject, field_name: str, json_path: str) -> str:
    field_value = json_object.get(field_name)
    if not isinstance(field_value, str) or not field_value.strip():
        raise ValueError(f"Expected {json_path}.{field_name} to be a non-empty string.")
    return field_value.strip()


def optional_object_field(json_object: JsonObject, field_name: str, json_path: str) -> JsonObject:
    field_value = json_object.get(field_name, {})
    if not isinstance(field_value, dict):
        raise ValueError(f"Expected {json_path}.{field_name} to be an object when present.")
    return field_value


def optional_string_list_field(json_object: JsonObject, field_name: str, json_path: str) -> list[str]:
    field_value = json_object.get(field_name, [])
    if not isinstance(field_value, list) or any(not isinstance(list_entry, str) for list_entry in field_value):
        raise ValueError(f"Expected {json_path}.{field_name} to be a list of strings when present.")
    return field_value


@dataclass(frozen=True)
class ProjectRef:
    source: str
    location: str
    branch: str | None = None

    @staticmethod
    def from_json(project_json: JsonObject) -> "ProjectRef":
        source = require_string_field(project_json, "source", "project")
        if source not in {"local", "github", "git"}:
            raise ValueError("Expected project.source to be one of: local, github, git.")

        location_field_name = "path" if source == "local" else "url"
        location = require_string_field(project_json, location_field_name, "project")
        branch = project_json.get("branch")
        if branch is not None and not isinstance(branch, str):
            raise ValueError("Expected project.branch to be a string when present.")
        return ProjectRef(source=source, location=location, branch=branch)


@dataclass(frozen=True)
class Requirement:
    id: str
    title: str
    description: str = ""
    source: str = ""

    @staticmethod
    def from_json(requirement_json: JsonObject, requirement_index: int) -> "Requirement":
        requirement_path = f"requirements[{requirement_index}]"
        return Requirement(
            id=require_string_field(requirement_json, "id", requirement_path),
            title=require_string_field(requirement_json, "title", requirement_path),
            description=str(requirement_json.get("description", "")),
            source=str(requirement_json.get("source", "")),
        )


@dataclass(frozen=True)
class Mitigation:
    title: str
    guidance: str
    references: list[str] = field(default_factory=list)

    @staticmethod
    def from_json(mitigation_json: JsonObject | None, parent_json_path: str) -> "Mitigation | None":
        if mitigation_json is None:
            return None
        if not isinstance(mitigation_json, dict):
            raise ValueError(f"Expected {parent_json_path}.mitigation to be an object when present.")
        mitigation_path = f"{parent_json_path}.mitigation"
        return Mitigation(
            title=require_string_field(mitigation_json, "title", mitigation_path),
            guidance=require_string_field(mitigation_json, "guidance", mitigation_path),
            references=optional_string_list_field(mitigation_json, "references", mitigation_path),
        )


@dataclass(frozen=True)
class WorkflowStep:
    id: str
    name: str
    capability: str
    adapter: str | None = None
    requirement_ids: list[str] = field(default_factory=list)
    parameters: JsonObject = field(default_factory=dict)
    mitigation: Mitigation | None = None

    @staticmethod
    def from_json(step_json: JsonObject, step_index: int) -> "WorkflowStep":
        step_path = f"steps[{step_index}]"
        adapter = step_json.get("adapter")
        if adapter is not None and not isinstance(adapter, str):
            raise ValueError(f"Expected {step_path}.adapter to be a string when present.")
        return WorkflowStep(
            id=require_string_field(step_json, "id", step_path),
            name=require_string_field(step_json, "name", step_path),
            capability=require_string_field(step_json, "capability", step_path),
            adapter=adapter,
            requirement_ids=optional_string_list_field(step_json, "requirement_ids", step_path),
            parameters=copy.deepcopy(optional_object_field(step_json, "parameters", step_path)),
            mitigation=Mitigation.from_json(step_json.get("mitigation"), step_path),
        )


@dataclass(frozen=True)
class WorkflowDefinition:
    id: str
    name: str
    version: str
    project: ProjectRef
    requirements: list[Requirement]
    steps: list[WorkflowStep]
    raw_definition: JsonObject

    @staticmethod
    def from_json(workflow_json: JsonObject) -> "WorkflowDefinition":
        workflow_id = require_string_field(workflow_json, "id", "workflow")
        name = require_string_field(workflow_json, "name", "workflow")
        version = require_string_field(workflow_json, "version", "workflow")

        project_json = workflow_json.get("project")
        if not isinstance(project_json, dict):
            raise ValueError("Expected workflow.project to be an object.")

        requirement_json_list = workflow_json.get("requirements", [])
        if not isinstance(requirement_json_list, list):
            raise ValueError("Expected workflow.requirements to be a list when present.")
        requirements: list[Requirement] = []
        for requirement_index, requirement_json in enumerate(requirement_json_list):
            if not isinstance(requirement_json, dict):
                raise ValueError(f"Expected requirements[{requirement_index}] to be an object.")
            requirements.append(Requirement.from_json(requirement_json, requirement_index))

        step_json_list = workflow_json.get("steps", [])
        if not isinstance(step_json_list, list):
            raise ValueError("Expected workflow.steps to be a list.")
        steps: list[WorkflowStep] = []
        for step_index, step_json in enumerate(step_json_list):
            if not isinstance(step_json, dict):
                raise ValueError(f"Expected steps[{step_index}] to be an object.")
            steps.append(WorkflowStep.from_json(step_json, step_index))

        requirement_ids = {requirement.id for requirement in requirements}
        for step in steps:
            unknown = sorted(set(step.requirement_ids) - requirement_ids)
            if unknown:
                joined = ", ".join(unknown)
                raise ValueError(f"Step {step.id} references unknown requirement(s): {joined}.")

        return WorkflowDefinition(
            id=workflow_id,
            name=name,
            version=version,
            project=ProjectRef.from_json(project_json),
            requirements=requirements,
            steps=steps,
            raw_definition=copy.deepcopy(workflow_json),
        )


@dataclass
class ExecutionContext:
    run_id: str
    workflow: WorkflowDefinition
    run_dir: Path
    evidence_dir: Path


@dataclass
class AdapterResult:
    status: str
    raw_output: JsonObject
    findings: list[JsonObject] = field(default_factory=list)
    exit_code: int | None = None
    metadata: JsonObject = field(default_factory=dict)


@dataclass
class ToolExecution:
    id: str
    step_id: str
    adapter_id: str
    capability: str
    status: str
    started_at: str
    ended_at: str
    exit_code: int | None
    evidence_file: str
    metadata: JsonObject = field(default_factory=dict)


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    description: str
    requirement_ids: list[str]
    step_id: str
    execution_id: str
    evidence_file: str
    mitigation: Mitigation | None = None


@dataclass
class RunResult:
    run_id: str
    workflow_id: str
    workflow_name: str
    workflow_version: str
    project: ProjectRef
    started_at: str
    ended_at: str
    status: str
    workflow_file: str
    executions: list[ToolExecution]
    findings: list[Finding]
    report_file: str = ""
