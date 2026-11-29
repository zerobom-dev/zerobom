"""Cloud-agnostic inventory backend interfaces, plugin registry, parser, and conformance."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from zerobom.backends.base import (
        BackendConfigError,
        BackendError,
        BackendLoadError,
        BackendQueryError,
        InventoryBackend,
        match_advisory_with_backend,
    )
    from zerobom.backends.conformance import (
        BackendConformanceCase,
        BackendConformanceError,
        assert_backend_conformance,
        build_default_conformance_case,
    )
    from zerobom.backends.dependency_track import DependencyTrackBackend
    from zerobom.backends.k8s_sbom import K8sSbomBackend
    from zerobom.backends.local_sbom import LocalSbomBackend, SbomParseError
    from zerobom.backends.oci_sbom import OciSbomBackend
    from zerobom.backends.registry import (
        BACKEND_ENTRY_POINT_GROUP,
        BackendRegistry,
        parse_backend_options,
    )
    from zerobom.backends.sbom_parser import (
        InMemoryComponentIndex,
        derive_sbom_asset,
        parse_cyclonedx_dict,
        parse_sbom_bytes,
        parse_spdx_dict,
    )

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "BackendConfigError": ("zerobom.backends.base", "BackendConfigError"),
    "BackendError": ("zerobom.backends.base", "BackendError"),
    "BackendLoadError": ("zerobom.backends.base", "BackendLoadError"),
    "BackendQueryError": ("zerobom.backends.base", "BackendQueryError"),
    "InventoryBackend": ("zerobom.backends.base", "InventoryBackend"),
    "match_advisory_with_backend": ("zerobom.backends.base", "match_advisory_with_backend"),
    "BackendConformanceCase": ("zerobom.backends.conformance", "BackendConformanceCase"),
    "BackendConformanceError": ("zerobom.backends.conformance", "BackendConformanceError"),
    "assert_backend_conformance": ("zerobom.backends.conformance", "assert_backend_conformance"),
    "build_default_conformance_case": (
        "zerobom.backends.conformance",
        "build_default_conformance_case",
    ),
    "DependencyTrackBackend": (
        "zerobom.backends.dependency_track",
        "DependencyTrackBackend",
    ),
    "K8sSbomBackend": ("zerobom.backends.k8s_sbom", "K8sSbomBackend"),
    "LocalSbomBackend": ("zerobom.backends.local_sbom", "LocalSbomBackend"),
    "SbomParseError": ("zerobom.backends.local_sbom", "SbomParseError"),
    "OciSbomBackend": ("zerobom.backends.oci_sbom", "OciSbomBackend"),
    "BACKEND_ENTRY_POINT_GROUP": ("zerobom.backends.registry", "BACKEND_ENTRY_POINT_GROUP"),
    "BackendRegistry": ("zerobom.backends.registry", "BackendRegistry"),
    "parse_backend_options": ("zerobom.backends.registry", "parse_backend_options"),
    "InMemoryComponentIndex": ("zerobom.backends.sbom_parser", "InMemoryComponentIndex"),
    "derive_sbom_asset": ("zerobom.backends.sbom_parser", "derive_sbom_asset"),
    "parse_cyclonedx_dict": ("zerobom.backends.sbom_parser", "parse_cyclonedx_dict"),
    "parse_sbom_bytes": ("zerobom.backends.sbom_parser", "parse_sbom_bytes"),
    "parse_spdx_dict": ("zerobom.backends.sbom_parser", "parse_spdx_dict"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    value = getattr(importlib.import_module(mod_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(__all__)


__all__ = [
    "BACKEND_ENTRY_POINT_GROUP",
    "BackendConfigError",
    "BackendConformanceCase",
    "BackendConformanceError",
    "BackendError",
    "BackendLoadError",
    "BackendQueryError",
    "BackendRegistry",
    "DependencyTrackBackend",
    "InMemoryComponentIndex",
    "InventoryBackend",
    "K8sSbomBackend",
    "LocalSbomBackend",
    "OciSbomBackend",
    "SbomParseError",
    "assert_backend_conformance",
    "build_default_conformance_case",
    "derive_sbom_asset",
    "match_advisory_with_backend",
    "parse_backend_options",
    "parse_cyclonedx_dict",
    "parse_sbom_bytes",
    "parse_spdx_dict",
]
