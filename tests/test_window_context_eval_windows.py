import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "eval"))
import window_context_eval as wce

SMALL = "small=2026-12-01T06:30:00Z/2026-12-01T06:52:00Z"
LARGE = "large=2026-12-01T05:47:00Z/2026-12-01T06:52:00Z"


def test_default_when_absent():
    windows, source = wce.resolve_windows([])
    assert windows == wce.WINDOWS and windows is not wce.WINDOWS
    assert source == "default"
    assert wce.windows_evidence(windows, source)["windows_source"] == "default"


def test_cli_windows_replace_defaults_and_record_source():
    windows, source = wce.resolve_windows([SMALL, LARGE])
    assert list(windows) == ["small", "large"]
    assert windows["small"] == ("2026-12-01T06:30:00Z", "2026-12-01T06:52:00Z")
    evidence = wce.windows_evidence(windows, source)
    assert source == "cli" and evidence["windows_source"] == "cli"
    assert evidence["windows"]["large"] == ["2026-12-01T05:47:00Z", "2026-12-01T06:52:00Z"]


@pytest.mark.parametrize("value", [
    "small", "small=2026-12-01T06:30:00Z", "=2026-12-01T06:30:00Z/2026-12-01T06:52:00Z",
    "small=notadate/2026-12-01T06:52:00Z", "small=2026-12-01T06:30:00/2026-12-01T06:52:00",
    "small=2026-12-01T06:52:00Z/2026-12-01T06:30:00Z", "small=2026-12-01T06:30:00Z/2026-12-01T06:30:00Z",
])
def test_invalid_window_values(value):
    with pytest.raises(ValueError):
        wce.parse_window_args([value])


def test_duplicate_names_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        wce.parse_window_args([SMALL, SMALL])


def test_cli_rejects_bad_window_and_cloud_combo(monkeypatch, tmp_path, capsys):
    base = ["window_context_eval.py", "--output", str(tmp_path / "out.json")]
    for extra in (["--window", "bad"],
                  ["--window", SMALL, "--cloud-base-url", "http://x/v1", "--cloud-model", "m"]):
        monkeypatch.setattr(sys, "argv", base + extra)
        with pytest.raises(SystemExit) as exit_info:
            wce.main()
        assert exit_info.value.code == 2
    assert "cannot be combined with cloud canary" in capsys.readouterr().err
