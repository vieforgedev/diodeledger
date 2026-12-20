"""Factory & MIT Clean-Room Hygiene Tests for DiodeLedger (Pilot #2)."""

from __future__ import annotations

from pathlib import Path

from scripts.factory_gate import run_factory_gate, spec_sha256
from scripts.mit_clean_guard import scan_repository

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_mit_clean_room_firewall_zero_violations() -> None:
    report = scan_repository(REPO_ROOT)
    assert report["passed"] is True, f"MIT violations: {report['violations']}"
    assert report["violations_count"] == 0
    assert report["scanned_files_count"] >= 10


def test_factory_gate_six_blocks_pass() -> None:
    result = run_factory_gate(REPO_ROOT, write_artifacts=False)
    assert result["passed"] is True, f"Factory blockers: {result['blockers']}"
    assert result["hygiene"]["meets_60_line_bar"] is True
    assert result["rolling_wave"]["passing_count"] >= 4
    assert len(result["spec_sha256"]) == 64


def test_spec_1_page_has_required_sections_and_stable_sha256() -> None:
    spec_text = (REPO_ROOT / "factory" / "SPEC_1_PAGE.md").read_text(encoding="utf-8")
    for heading in ("## 1. Problem Statement", "## 2. Inputs, Outputs", "## 3. Pre-Mortem", "## 4. Measurable Acceptance"):
        assert heading in spec_text
    assert len(spec_sha256(REPO_ROOT)) == 64
