from __future__ import annotations

from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from .models import RunResult, WorkflowDefinition


def append_text(parent: ET.Element, tag: str, text: Any) -> ET.Element:
    child = ET.SubElement(parent, tag)
    child.text = "" if text is None else str(text)
    return child


class XmlReportGenerator:
    """Report generator for developer-readable XML output."""

    def write(self, run_dir: Path, run_result: RunResult, workflow: WorkflowDefinition) -> Path:
        path = run_dir / "report.xml"
        root = ET.Element("security-workflow-report", attrib={"version": "0.1"})

        summary = ET.SubElement(root, "summary")
        append_text(summary, "run-id", run_result.run_id)
        append_text(summary, "status", run_result.status)
        append_text(summary, "started-at", run_result.started_at)
        append_text(summary, "ended-at", run_result.ended_at)

        workflow_node = ET.SubElement(root, "workflow")
        append_text(workflow_node, "id", workflow.id)
        append_text(workflow_node, "name", workflow.name)
        append_text(workflow_node, "version", workflow.version)
        append_text(workflow_node, "definition-file", run_result.workflow_file)

        project_node = ET.SubElement(root, "project")
        append_text(project_node, "source", workflow.project.source)
        append_text(project_node, "location", workflow.project.location)
        if workflow.project.branch:
            append_text(project_node, "branch", workflow.project.branch)

        requirements_node = ET.SubElement(root, "requirements")
        for requirement in workflow.requirements:
            requirement_node = ET.SubElement(requirements_node, "requirement", attrib={"id": requirement.id})
            append_text(requirement_node, "title", requirement.title)
            append_text(requirement_node, "description", requirement.description)
            append_text(requirement_node, "source", requirement.source)

        executions_node = ET.SubElement(root, "executions")
        for execution in run_result.executions:
            execution_node = ET.SubElement(executions_node, "execution", attrib={"id": execution.id})
            append_text(execution_node, "step-id", execution.step_id)
            append_text(execution_node, "adapter-id", execution.adapter_id)
            append_text(execution_node, "capability", execution.capability)
            append_text(execution_node, "status", execution.status)
            append_text(execution_node, "started-at", execution.started_at)
            append_text(execution_node, "ended-at", execution.ended_at)
            append_text(execution_node, "exit-code", execution.exit_code)
            append_text(execution_node, "evidence-file", execution.evidence_file)

        findings_node = ET.SubElement(root, "findings")
        for finding in run_result.findings:
            finding_node = ET.SubElement(findings_node, "finding", attrib={"id": finding.id})
            append_text(finding_node, "title", finding.title)
            append_text(finding_node, "severity", finding.severity)
            append_text(finding_node, "description", finding.description)
            append_text(finding_node, "step-id", finding.step_id)
            append_text(finding_node, "execution-id", finding.execution_id)
            append_text(finding_node, "evidence-file", finding.evidence_file)

            links_node = ET.SubElement(finding_node, "requirement-links")
            for requirement_id in finding.requirement_ids:
                append_text(links_node, "requirement-id", requirement_id)

            if finding.mitigation:
                mitigation_node = ET.SubElement(finding_node, "mitigation")
                append_text(mitigation_node, "title", finding.mitigation.title)
                append_text(mitigation_node, "guidance", finding.mitigation.guidance)
                references_node = ET.SubElement(mitigation_node, "references")
                for reference in finding.mitigation.references:
                    append_text(references_node, "reference", reference)

        ET.indent(root, space="  ")
        path.parent.mkdir(parents=True, exist_ok=True)
        ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
        return path
