
"""Tests for VibeGuard configuration loading."""

import pytest
from pydantic import ValidationError

from vibeguard.config import ScanConfig, load_config


def test_default_config():
    config = ScanConfig()

    assert config.scanners == ["gitleaks", "semgrep", "osv"]
    assert config.fail_on == "high"
    assert config.offline is False
    assert config.exclude == []
    assert config.max_file_size == 1_000_000


def test_load_valid_config(sample_config_file):
    config = load_config(sample_config_file)

    assert config.scanners == ["gitleaks", "semgrep"]
    assert config.fail_on == "high"
    assert config.offline is False
    assert config.exclude == [".venv/"]
    assert config.max_file_size == 1_000_000


def test_missing_config_file(tmp_path):
    missing = tmp_path / "missing.yml"

    with pytest.raises(FileNotFoundError):
        load_config(missing)


def test_invalid_yaml(tmp_path):
    config_file = tmp_path / "invalid.yml"
    config_file.write_text("scanners: [gitleaks, semgrep", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid YAML"):
        load_config(config_file)


def test_config_must_be_mapping(tmp_path):
    config_file = tmp_path / "invalid.yml"
    config_file.write_text("- gitleaks\n- semgrep\n", encoding="utf-8")

    with pytest.raises(ValueError, match="mapping"):
        load_config(config_file)


def test_unknown_config_field(tmp_path):
    config_file = tmp_path / "invalid.yml"
    config_file.write_text("unknown_option: true\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid configuration"):
        load_config(config_file)


def test_invalid_max_file_size(tmp_path):
    config_file = tmp_path / "invalid.yml"
    config_file.write_text("max_file_size: -100\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid configuration"):
        load_config(config_file)


def test_empty_config_file(tmp_path):
    config_file = tmp_path / "empty.yml"
    config_file.write_text("", encoding="utf-8")

    config = load_config(config_file)

    assert config.scanners == ["gitleaks", "semgrep", "osv"]


def test_invalid_yaml_value_type(tmp_path):
    config_file = tmp_path / "invalid.yml"
    config_file.write_text("offline: [true, false]\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid configuration"):
        load_config(config_file)
