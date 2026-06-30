from __future__ import annotations

from ..models import WorkflowStep
from .ssh_helper import SshConnection


def read_string_parameter(step: WorkflowStep, parameter_name: str) -> str:
    parameter_value = step.parameters.get(parameter_name)
    if not isinstance(parameter_value, str) or not parameter_value.strip():
        raise ValueError(f"Expected step {step.id} parameter {parameter_name} to be a non-empty string.")
    return parameter_value.strip()


def read_optional_string_parameter(step: WorkflowStep, parameter_name: str, default: str) -> str:
    parameter_value = step.parameters.get(parameter_name, default)
    if not isinstance(parameter_value, str) or not parameter_value.strip():
        raise ValueError(f"Expected step {step.id} parameter {parameter_name} to be a non-empty string.")
    return parameter_value.strip()


def read_integer_parameter(step: WorkflowStep, parameter_name: str, default: int) -> int:
    parameter_value = step.parameters.get(parameter_name, default)
    if isinstance(parameter_value, str) and parameter_value.isdecimal():
        return int(parameter_value)
    if not isinstance(parameter_value, int):
        raise ValueError(f"Expected step {step.id} parameter {parameter_name} to be an integer.")
    return parameter_value


def read_boolean_parameter(step: WorkflowStep, parameter_name: str, default: bool) -> bool:
    parameter_value = step.parameters.get(parameter_name, default)
    if isinstance(parameter_value, str) and parameter_value.lower() in {"true", "false"}:
        return parameter_value.lower() == "true"
    if not isinstance(parameter_value, bool):
        raise ValueError(f"Expected step {step.id} parameter {parameter_name} to be true or false.")
    return parameter_value


def read_string_list_parameter(step: WorkflowStep, parameter_name: str, default: list[str]) -> list[str]:
    parameter_value = step.parameters.get(parameter_name, default)
    if not isinstance(parameter_value, list) or any(not isinstance(entry, str) for entry in parameter_value):
        raise ValueError(f"Expected step {step.id} parameter {parameter_name} to be a list of strings.")
    return parameter_value


def read_ssh_connection(step: WorkflowStep) -> SshConnection:
    return SshConnection(
        host=read_string_parameter(step, "host"),
        username=read_string_parameter(step, "username"),
        password_environment_variable=read_string_parameter(step, "password_env_var"),
        port=read_integer_parameter(step, "port", 22),
    )
