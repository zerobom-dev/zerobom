"""Shared pytest configuration and sdist portability collection guards."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BENCHMARK_TESTS = frozenset({"test_benchmarks.py"})
_PLUGIN_TESTS = frozenset(
    {"test_cloud_plugins.py", "test_cloud_resilience.py", "test_cloud_emulators.py"}
)


def pytest_ignore_collect(collection_path: Path, config: pytest.Config) -> bool:
    """Skip test modules whose companion workspace dirs or extras are absent."""
    del config
    name = collection_path.name
    if name in _BENCHMARK_TESTS and (
        not (_REPO_ROOT / "benchmarks").is_dir() or importlib.util.find_spec("benchmarks") is None
    ):
        return True
    return name in _PLUGIN_TESTS and (
        not (_REPO_ROOT / "plugins").is_dir()
        or importlib.util.find_spec("boto3") is None
        or importlib.util.find_spec("zerobom_aws") is None
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Auto-skip repo-layout tests when executed from an unpacked source tarball."""
    del config
    has_full_repo = (
        (_REPO_ROOT / "benchmarks").is_dir()
        and (_REPO_ROOT / "plugins").is_dir()
        and (_REPO_ROOT / "docs").is_dir()
    )
    if has_full_repo:
        return
    skip_repo = pytest.mark.skip(
        reason="Requires full repository checkout (benchmarks/, plugins/, docs/)."
    )
    for item in items:
        if "repo_only" in item.keywords:
            item.add_marker(skip_repo)
