
"""Shared pytest fixtures for VibeGuard tests."""

import pytest


@pytest.fixture
def target_dir(tmp_path):
    """Create a temporary repository directory."""
    target = tmp_path / "sample_repository"
    target.mkdir()
    return target


@pytest.fixture
def sample_config_file(tmp_path):
    """Create a valid sample VibeGuard YAML configuration."""
    config = tmp_path / ".vibeguard.yml"
    config.write_text(
        """
scanners:
  - gitleaks
  - semgrep
fail_on: high
offline: false
exclude:
  - .venv/
max_file_size: 1000000
""",
        encoding="utf-8",
    )
    return config
