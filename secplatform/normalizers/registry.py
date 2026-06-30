from __future__ import annotations

from ..models import AdapterResult, Finding, ToolExecution, WorkflowStep
from .base import ResultNormalizer
from .default import DefaultFindingNormalizer
from .gitleaks import GitleaksNormalizer
from .semgrep import SemgrepNormalizer
from .trivy import TrivyNormalizer
from .zap import ZapNormalizer


NORMALIZER_CLASSES: dict[str, type[ResultNormalizer]] = {
    DefaultFindingNormalizer.id: DefaultFindingNormalizer,
    GitleaksNormalizer.id: GitleaksNormalizer,
    SemgrepNormalizer.id: SemgrepNormalizer,
    TrivyNormalizer.id: TrivyNormalizer,
    ZapNormalizer.id: ZapNormalizer,
}


class NormalizerRegistry:
    def __init__(self, normalizers: list[ResultNormalizer]) -> None:
        self._normalizers = {normalizer.id: normalizer for normalizer in normalizers}

    def list_normalizers(self) -> list[ResultNormalizer]:
        return sorted(self._normalizers.values(), key=lambda normalizer: normalizer.id)

    def select(self, step: WorkflowStep, execution: ToolExecution) -> ResultNormalizer:
        default = self._normalizers.get(DefaultFindingNormalizer.id)
        for normalizer in self._normalizers.values():
            if execution.adapter_id in normalizer.adapter_ids:
                return normalizer
        for normalizer in self._normalizers.values():
            if step.capability in normalizer.capabilities:
                return normalizer
        if default is not None:
            return default
        raise ValueError(f"No normalizer registered for adapter {execution.adapter_id}.")

    def normalise(
        self,
        step: WorkflowStep,
        execution: ToolExecution,
        adapter_result: AdapterResult,
    ) -> list[Finding]:
        return self.select(step, execution).normalise(step, execution, adapter_result)


def build_normalizer_registry() -> NormalizerRegistry:
    normalizers = [normalizer_class() for normalizer_class in NORMALIZER_CLASSES.values()]
    return NormalizerRegistry(normalizers=normalizers)
