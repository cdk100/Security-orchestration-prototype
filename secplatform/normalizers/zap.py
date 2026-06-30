from __future__ import annotations

from ..models import AdapterResult, Finding, ToolExecution, WorkflowStep


class ZapNormalizer:
    id = "owasp-zap"
    adapter_ids = ("owasp-zap",)
    capabilities = ("dynamic-application-security-test", "dast")

    def normalise(
        self,
        step: WorkflowStep,
        execution: ToolExecution,
        adapter_result: AdapterResult,
    ) -> list[Finding]:
        zap_report = adapter_result.raw_output.get("zap_report", {})
        if not isinstance(zap_report, dict):
            return []

        findings: list[Finding] = []
        for site in zap_report.get("site", []):
            if not isinstance(site, dict):
                continue
            site_name = str(site.get("@name", site.get("name", "unknown site")))
            alerts = site.get("alerts", [])
            if not isinstance(alerts, list):
                continue
            for alert_index, alert in enumerate(alerts, start=1):
                if not isinstance(alert, dict):
                    continue
                plugin_id = str(alert.get("pluginid", alert.get("pluginId", f"alert-{alert_index}")))
                alert_name = str(alert.get("name", "ZAP alert"))
                risk = str(alert.get("riskdesc", alert.get("risk", "informational"))).lower()
                description = str(alert.get("desc", alert.get("description", "ZAP alert detected.")))
                findings.append(
                    Finding(
                        id=f"{execution.id}-{plugin_id}-{alert_index}",
                        title=f"OWASP ZAP alert: {alert_name}",
                        severity=self._normalise_risk(risk),
                        description=f"{description} Site: {site_name}.",
                        requirement_ids=step.requirement_ids,
                        step_id=step.id,
                        execution_id=execution.id,
                        evidence_file=execution.evidence_file,
                        mitigation=step.mitigation,
                    )
                )
        return findings

    @staticmethod
    def _normalise_risk(risk: str) -> str:
        primary_risk = risk.split("(", 1)[0].strip()
        if "high" in primary_risk:
            return "high"
        if "medium" in primary_risk:
            return "medium"
        if "low" in primary_risk:
            return "low"
        return "info"
