from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .adapters import build_registry
from .normalizers import build_normalizer_registry
from .orchestrator import WorkflowOrchestrator
from .reporting import XmlReportGenerator
from .repositories import EvidenceRepository, WorkflowRepository


def validate_command(args: argparse.Namespace) -> int:
    try:
        workflow = WorkflowRepository().load(args.workflow)
    except ValueError as exc:
        print(f"Validation failed: {exc}", file=sys.stderr)
        return 1
    print(f"Valid workflow: {workflow.id} ({len(workflow.steps)} step(s))")
    return 0


def adapters_command(args: argparse.Namespace) -> int:
    registry = build_registry()
    for adapter in registry.list_adapters():
        capabilities = ", ".join(adapter.capabilities)
        print(f"{adapter.id}: {capabilities}")
    return 0


def normalizers_command(args: argparse.Namespace) -> int:
    registry = build_normalizer_registry()
    for normalizer in registry.list_normalizers():
        adapters = ", ".join(normalizer.adapter_ids)
        capabilities = ", ".join(normalizer.capabilities)
        print(f"{normalizer.id}: adapters={adapters}; capabilities={capabilities}")
    return 0


def run_command(args: argparse.Namespace) -> int:
    try:
        workflow = WorkflowRepository().load(args.workflow)
        orchestrator = WorkflowOrchestrator(
            registry=build_registry(),
            normalizer_registry=build_normalizer_registry(),
            evidence_repository=EvidenceRepository(args.output),
            report_generator=XmlReportGenerator(),
        )
        run_result = orchestrator.run(workflow, args.workflow)
    except ValueError as exc:
        print(f"Run failed: {exc}", file=sys.stderr)
        return 1

    run_dir = args.output / run_result.run_id
    print(f"Run complete: {run_result.run_id}")
    print(f"Status: {run_result.status}")
    print(f"Report: {run_dir / run_result.report_file}")
    print(f"Execution metadata: {run_dir / 'run.json'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sec-orchestrator",
        description="Barebones security workflow orchestration prototype.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate", help="Validate a workflow JSON file.")
    validate.add_argument("workflow", type=Path)
    validate.set_defaults(func=validate_command)

    run = subparsers.add_parser("run", help="Execute a workflow and write evidence plus XML report.")
    run.add_argument("workflow", type=Path)
    run.add_argument("--output", "-o", type=Path, default=Path("runs"), help="Directory for workflow runs.")
    run.set_defaults(func=run_command)

    adapters = subparsers.add_parser("adapters", help="List registered tool adapters.")
    adapters.set_defaults(func=adapters_command)

    normalizers = subparsers.add_parser("normalizers", help="List registered result normalizers.")
    normalizers.set_defaults(func=normalizers_command)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
