"""Test-only admission fixture. Never imported by application or hosted real-data runners."""
from quantedge.experiment_registry import Registry as ProductionRegistry

class Registry(ProductionRegistry):
    def require_admission(self):
        # Trusted synthetic unit-test harness only. Not a security sandbox.
        return None
