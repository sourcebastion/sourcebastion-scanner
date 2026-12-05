"""Inventory budgets for the default and staging large-inventory profiles."""

LARGE_PROFILE = "staging-large-v1"
DEFAULT_LIMITS = {
    "pipeline_wall_seconds": 150,
    "semantic_checks": 5_000_000,
    "inventory_bytes": 64 * 1024**2,
    "sbom_bytes": 64 * 1024**2,
    "diagnostic_job_bytes": 256 * 1024**2,
    "export_nodes": 2_000_000,
}
LARGE_LIMITS = {
    "pipeline_wall_seconds": 300,
    "semantic_checks": 15_000_000,
    "inventory_bytes": 128 * 1024**2,
    "sbom_bytes": 160 * 1024**2,
    "diagnostic_job_bytes": 384 * 1024**2,
    "export_nodes": 4_000_000,
}


def inventory_capacity(profile):
    if profile is None:
        return DEFAULT_LIMITS.copy()
    if profile == LARGE_PROFILE:
        return LARGE_LIMITS.copy()
    raise ValueError("invalid-inventory-capacity-profile")
