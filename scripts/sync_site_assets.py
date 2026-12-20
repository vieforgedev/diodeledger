#!/usr/bin/env python3
"""Sync zero-dependency KeyDiode/Core libs and unmodified Cognizant runtime into static sites.

Pure Python stdlib (0 external packages). Keeps each folder under sites/ self-contained
for independent Cloudflare Pages deployment while preserving Apache-2.0 attribution for runtime/.
"""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SITES_DIR = REPO_ROOT / "sites"
AGENTIC_SITES = ("primary", "partner-clean", "partner-rogue")
SKIP_RUNTIME_FILES = frozenset({"agent-runner.bundle.js"})


def _copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def sync_local_libs(repo_root: Path = REPO_ROOT) -> int:
    """Copy packages/key-diode/src/*.js and core/three_way_match.js into sites/*/vendor/."""
    copied = 0
    key_diode_src = repo_root / "packages" / "key-diode" / "src"
    core_src = repo_root / "core" / "three_way_match.js"

    for site in ("primary", "vault", "partner-clean", "partner-rogue"):
        target_kd = repo_root / "sites" / site / "vendor" / "key-diode"
        target_kd.mkdir(parents=True, exist_ok=True)
        for js_file in sorted(key_diode_src.glob("*.js")):
            _copy_file(js_file, target_kd / js_file.name)
            copied += 1

    _copy_file(core_src, repo_root / "sites" / "primary" / "vendor" / "core" / "three_way_match.js")
    copied += 1
    return copied


def sync_cognizant_runtime(runtime_src: Path, repo_root: Path = REPO_ROOT) -> int:
    """Copy official Cognizant runtime/ into each agentic site (skipping unused non-static bundle)."""
    if not runtime_src.is_dir():
        raise FileNotFoundError(f"Runtime source directory not found: {runtime_src}")
    copied = 0
    for site in AGENTIC_SITES:
        dst_root = repo_root / "sites" / site / "runtime"
        if dst_root.exists():
            shutil.rmtree(dst_root)
        for src_file in sorted(runtime_src.rglob("*")):
            if not src_file.is_file():
                continue
            if src_file.name in SKIP_RUNTIME_FILES:
                continue
            rel = src_file.relative_to(runtime_src)
            _copy_file(src_file, dst_root / rel)
            copied += 1
    return copied


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync static site libraries and Cognizant browser runtime.")
    parser.add_argument(
        "--cognizant-runtime",
        type=Path,
        default=None,
        help="Optional path to skills/agentify-website/runtime/ from cognizant-ai-labs/agentic-web.",
    )
    args = parser.parse_args(argv)

    libs_count = sync_local_libs(REPO_ROOT)
    print(f"[OK] Synced {libs_count} local zero-dep ESM library file(s) into sites/*/vendor/.")

    if args.cognizant_runtime is not None:
        rt_count = sync_cognizant_runtime(args.cognizant_runtime.resolve(), REPO_ROOT)
        print(f"[OK] Synced {rt_count} unmodified Cognizant runtime file(s) into {len(AGENTIC_SITES)} agentic site(s).")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
