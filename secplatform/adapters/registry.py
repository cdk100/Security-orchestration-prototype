from __future__ import annotations

from ..models import WorkflowStep
from .base import ToolAdapter
from .gitleaks import GitleaksAdapter
from .noop import NoOpAdapter
from .semgrep import SemgrepAdapter
from .trivy import TrivyAdapter
from .zap import ZapAdapter


ADAPTER_CLASSES: dict[str, type[ToolAdapter]] = {
    GitleaksAdapter.id: GitleaksAdapter,
    NoOpAdapter.id: NoOpAdapter,
    SemgrepAdapter.id: SemgrepAdapter,
    TrivyAdapter.id: TrivyAdapter,
    ZapAdapter.id: ZapAdapter,
}


class AdapterRegistry:
    def __init__(self, adapters: list[ToolAdapter]) -> None:
        self._adapters = {adapter.id: adapter for adapter in adapters}

    def list_adapters(self) -> list[ToolAdapter]:
        return sorted(self._adapters.values(), key=lambda adapter: adapter.id)

    def select(self, step: WorkflowStep) -> ToolAdapter:
        if step.adapter:
            adapter = self._adapters.get(step.adapter)
            if adapter is None:
                raise ValueError(f"Step {step.id} requested unknown adapter: {step.adapter}.")
            if step.capability not in adapter.capabilities:
                raise ValueError(
                    f"Adapter {adapter.id} does not support capability {step.capability} "
                    f"for step {step.id}."
                )
            return adapter

        for adapter in self._adapters.values():
            if step.capability in adapter.capabilities:
                return adapter
        raise ValueError(f"No adapter registered for capability {step.capability} in step {step.id}.")


def build_registry() -> AdapterRegistry:
    adapters = [adapter_class() for adapter_class in ADAPTER_CLASSES.values()]
    return AdapterRegistry(adapters=adapters)
