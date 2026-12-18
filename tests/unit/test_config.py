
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


def test_load_config_none_returns_defaults():
    config = load_config(None)

    assert config.scanners == ["gitleaks", "semgrep", "osv"]
    assert config.fail_on == "high"
    assert config.offline is False
    assert config.exclude == []
    assert config.max_file_size == 1_000_000


def test_load_config_rejects_directory(tmp_path):
    config_dir = tmp_path / "config_dir"
    config_dir.mkdir()

    with pytest.raises(ValueError, match="must be a file"):
        load_config(config_dir)


def test_load_config_invalid_utf8(tmp_path):
    config_file = tmp_path / "invalid_utf8.yml"
    config_file.write_bytes(b"\xff\xfe\xfa")

    with pytest.raises(ValueError, match="UTF-8"):
        load_config(config_file)


def test_invalid_fail_on_in_config(tmp_path):
    config_file = tmp_path / "invalid_fail_on.yml"
    config_file.write_text("fail_on: urgent\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid configuration"):
        load_config(config_file)


@pytest.mark.parametrize(
    ("yaml_content", "expected_error"),
    [
        ("scanners: []\n", "At least one scanner"),
        ('scanners: ["gitleaks", ""]\n', "cannot be empty"),
        ('scanners: ["   "]\n', "cannot be empty"),
        ("scanners: [trivy]\n", "Unsupported scanner"),
    ],
)
def test_invalid_scanners_in_config(tmp_path, yaml_content, expected_error):
    config_file = tmp_path / "invalid_scanners.yml"
    config_file.write_text(yaml_content, encoding="utf-8")

    with pytest.raises(ValueError, match=expected_error):
        load_config(config_file)


def test_scanners_and_fail_on_normalized_and_deduplicated(tmp_path):
    config_file = tmp_path / "normalized.yml"
    config_file.write_text(
        """
scanners:
  - " OSV "
  - Gitleaks
  - osv
  - Semgrep
  - GITLEAKS
fail_on: " CRITICAL "
""",
        encoding="utf-8",
    )

    config = load_config(config_file)

    assert config.scanners == ["osv", "gitleaks", "semgrep"]
    assert config.fail_on == "critical"


@pytest.mark.parametrize("raw_value", ["0", "true", "false"])
def test_max_file_size_rejects_zero_and_booleans_in_yaml(tmp_path, raw_value):
    config_file = tmp_path / "invalid_size.yml"
    config_file.write_text(f"max_file_size: {raw_value}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid configuration"):
        load_config(config_file)


@pytest.mark.parametrize("invalid_size", [0, True, False])
def test_scan_config_rejects_zero_and_bool_max_file_size(invalid_size):
    with pytest.raises(ValidationError):
        ScanConfig(max_file_size=invalid_size)
