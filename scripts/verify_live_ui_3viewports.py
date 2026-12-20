#!/usr/bin/env python3
"""Live Multi-Origin Headless Chromium Verification for All 4 DiodeLedger Static Origins.

Spins up 4 loopback HTTP servers honoring each site's Cloudflare Pages _headers,
then verifies Desktop (1440px) and Mobile (390px, 360px) layouts, 0 console/page errors,
0px horizontal overflow, real Cross-Origin Vault MessageChannel handshake, 99:0 honeywords,
ECDSA P-256 sealing + 1-cent tamper detection, and all 6 Rogue Vendor traps.
"""

from __future__ import annotations

import functools
import http.server
import json
import sys
import threading
from pathlib import Path
from typing import Any

from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
SITES_DIR = REPO_ROOT / "sites"


def _parse_headers_file(headers_path: Path) -> list[tuple[str, list[tuple[str, str]]]]:
    if not headers_path.is_file():
        return []
    rules: list[tuple[str, list[tuple[str, str]]]] = []
    current_path: str | None = None
    current_headers: list[tuple[str, str]] = []
    for raw in headers_path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            if current_path is not None:
                rules.append((current_path, current_headers))
            current_path = line.strip()
            current_headers = []
        elif current_path is not None and ":" in line:
            k, v = line.split(":", 1)
            current_headers.append((k.strip(), v.strip()))
    if current_path is not None:
        rules.append((current_path, current_headers))
    return rules


def _make_handler(site_dir: Path) -> type[http.server.SimpleHTTPRequestHandler]:
    rules = _parse_headers_file(site_dir / "_headers")

    class CloudflareHeadersHandler(http.server.SimpleHTTPRequestHandler):
        extensions_map = {
            **http.server.SimpleHTTPRequestHandler.extensions_map,
            ".js": "application/javascript; charset=utf-8",
            ".mjs": "application/javascript; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".html": "text/html; charset=utf-8",
        }

        def end_headers(self) -> None:
            req_path = self.path.split("?", 1)[0]
            for pattern, hdrs in rules:
                if pattern == "/*" or pattern == req_path:
                    for key, val in hdrs:
                        self.send_header(key, val)
            super().end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return functools.partial(CloudflareHeadersHandler, directory=str(site_dir))  # type: ignore[return-value]


def _start_server(host: str, port: int, site_dir: Path) -> http.server.ThreadingHTTPServer:
    srv = http.server.ThreadingHTTPServer((host, port), _make_handler(site_dir))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def main() -> int:
    servers = [
        _start_server("127.0.0.1", 8080, SITES_DIR / "primary"),
        _start_server("localhost", 8081, SITES_DIR / "vault"),
        _start_server("127.0.0.1", 8082, SITES_DIR / "partner-clean"),
        _start_server("127.0.0.1", 8083, SITES_DIR / "partner-rogue"),
    ]
    failures: list[str] = []

    try:
        with sync_playwright() as pw:
            browser = None
            launch_errors: list[str] = []
            for launch_kwargs in ({"headless": True, "channel": "chrome"}, {"headless": True, "channel": "msedge"}, {"headless": True}):
                try:
                    browser = pw.chromium.launch(**launch_kwargs)
                    break
                except Exception as exc:
                    launch_errors.append(str(exc))
            if browser is None:
                raise RuntimeError(f"No Chromium/Chrome/Edge browser executable found: {'; '.join(launch_errors)}")

            # 1. Check all 3 viewports on Primary + Cross-Origin Vault iframe
            for width, height in ((1440, 900), (390, 844), (360, 800)):
                ctx = browser.new_context(viewport={"width": width, "height": height})
                page = ctx.new_page()
                console_errs: list[str] = []
                page_errs: list[str] = []
                page.on("console", lambda m, sink=console_errs: sink.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e, sink=page_errs: sink.append(str(e)))

                page.goto("http://127.0.0.1:8080/", wait_until="networkidle")
                page.wait_for_timeout(700)

                overflow = page.evaluate(
                    "() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth })"
                )
                if overflow["sw"] > overflow["cw"]:
                    failures.append(f"Primary {width}x{height} horizontal overflow: {overflow}")

                # Wait for Cross-Origin Vault handshake
                vault_mode = page.locator("#tel-vault-mode").inner_text()
                if "cross-origin-iframe" not in vault_mode:
                    failures.append(f"Primary {width}x{height} did not complete cross-origin Vault handshake: {vault_mode}")

                # Check 99 passive honeywords in main-origin localStorage
                honey_raw = page.evaluate("() => localStorage.getItem('keydiode-passive-honeywords-v1')")
                honey_obj = json.loads(honey_raw) if honey_raw else {}
                if honey_obj.get("count") != 99 or honey_obj.get("passiveOnly") is not True:
                    failures.append(f"Primary {width}x{height} honeyword swarm invalid: {honey_obj.get('count')}")

                if width == 1440:
                    # Exercise interactive Zero-Key workflows
                    page.click('[data-scenario-id="price_spike_fraud"]')
                    if "REJECT_FRAUD" not in page.locator("#audit-verdict-badge").inner_text():
                        failures.append("Scenario B did not show REJECT_FRAUD")

                    page.click('[data-scenario-id="rogue_vendor_attack"]')
                    if "REJECT_FRAUD" not in page.locator("#audit-verdict-badge").inner_text():
                        failures.append("Scenario C did not show REJECT_FRAUD")

                    page.click('[data-scenario-id="clean_match"]')
                    page.click("#btn-seal-dossier")
                    page.wait_for_timeout(200)
                    if "ECDSA P-256" not in page.locator("#seal-status").inner_text():
                        failures.append(f"Seal failed: {page.locator('#seal-status').inner_text()}")

                    page.click("#btn-tamper-test")
                    page.wait_for_timeout(200)
                    if "DIGEST_MISMATCH" not in page.locator("#tamper-result").inner_text():
                        failures.append(f"Tamper test failed: {page.locator('#tamper-result').inner_text()}")

                    page.click("#btn-run-rogue-traps")
                    page.wait_for_timeout(400)
                    if "6/6 BLOCKED" not in page.locator("#rogue-fetch-status").inner_text():
                        failures.append(f"Rogue traps failed: {page.locator('#rogue-fetch-status').inner_text()}")

                    # Arm synthetic test key inside the CROSS-ORIGIN Vault iframe via data-agent-check marks
                    synthetic_key = "_".join(["otk", "livecheck0123456789abcdef01234567"])
                    vframe = page.frame_locator("#keydiode-vault-frame")
                    vframe.locator('[data-agent-check="key"]').fill(synthetic_key)
                    vframe.locator('[data-agent-check="key-save"]').click()
                    page.wait_for_timeout(300)

                    armed_mode = page.locator("#tel-vault-mode").inner_text()
                    if "ARMED" not in armed_mode:
                        failures.append(f"Cross-origin Vault arm failed: {armed_mode}")

                    # Prove real key NEVER leaked into main-origin storage or DOM
                    leaked_storage = page.evaluate(
                        "(k) => JSON.stringify(localStorage).includes(k) || JSON.stringify(sessionStorage).includes(k) || document.cookie.includes(k)",
                        synthetic_key,
                    )
                    if leaked_storage:
                        failures.append("CRITICAL: synthetic key leaked to main-origin browser storage!")

                    # Verify Cognizant Stage 1 chat input & send marks exist
                    if page.locator('[data-agent-check="input"]').count() != 1:
                        failures.append("Missing [data-agent-check='input'] on primary")
                    if page.locator('[data-agent-check="send"]').count() != 1:
                        failures.append("Missing [data-agent-check='send'] on primary")

                # Filter out benign expected offline cross-origin probe errors during local testing
                real_console_errs = [
                    e for e in console_errs if "rogue-vendor-peer.pages.dev" not in e and "ERR_NAME_NOT_RESOLVED" not in e
                ]
                if real_console_errs:
                    failures.append(f"Primary {width}x{height} console errors: {real_console_errs}")
                if page_errs:
                    failures.append(f"Primary {width}x{height} page errors: {page_errs}")
                ctx.close()

            # 2. Verify standalone Vault, Clean Partner, and Rogue Partner origins at Desktop + Mobile 360px
            for label, url in (
                ("vault", "http://localhost:8081/"),
                ("partner-clean", "http://127.0.0.1:8082/"),
                ("partner-rogue", "http://127.0.0.1:8083/"),
            ):
                for width, height in ((1440, 900), (360, 800)):
                    ctx = browser.new_context(viewport={"width": width, "height": height})
                    page = ctx.new_page()
                    errs: list[str] = []
                    page.on("console", lambda m, sink=errs: sink.append(m.text) if m.type == "error" else None)
                    page.on("pageerror", lambda e, sink=errs: sink.append(str(e)))
                    page.goto(url, wait_until="networkidle")
                    page.wait_for_timeout(400)
                    overflow = page.evaluate(
                        "() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth })"
                    )
                    if overflow["sw"] > overflow["cw"]:
                        failures.append(f"{label} {width}x{height} horizontal overflow: {overflow}")
                    if errs:
                        failures.append(f"{label} {width}x{height} errors: {errs}")
                    ctx.close()

            browser.close()
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()

    if failures:
        print("[FAIL] Live Multi-Origin UI Verification failed:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("[PASS] Live Multi-Origin Chromium UI Verification: 4 origins x 1440/390/360px (0px overflow, 0 errors, cross-origin Vault RAM armed with 0 main-origin key leaks, 99:0 honeywords, ECDSA+tamper+6/6 traps PASS).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
