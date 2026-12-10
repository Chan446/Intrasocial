"""Single-command launcher for IntraSocial (FastAPI REST API + Streamlit Web UI)."""

from __future__ import annotations

import argparse
from pathlib import Path
import signal
import subprocess
import sys
import time

import httpx

from intrasocial.config import API_HOST, API_PORT, UI_HOST, UI_PORT, detect_lan_ip

ROOT_DIR = Path(__file__).resolve().parent
STREAMLIT_ENTRY = ROOT_DIR / "intrasocial" / "ui.py"


def wait_for_api(url: str, timeout_seconds: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{url}/api/v1/health", timeout=1.5)
            if resp.is_success:
                return True
        except Exception:
            pass
        time.sleep(0.35)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Run IntraSocial LAN Platform")
    parser.add_argument("--api-only", action="store_true", help="Start only the FastAPI backend")
    parser.add_argument("--ui-only", action="store_true", help="Start only the Streamlit frontend")
    args = parser.parse_args()

    lan_ip = detect_lan_ip()
    processes: list[subprocess.Popen[bytes]] = []

    def shutdown(*_args: object) -> None:
        print("\nShutting down IntraSocial services...")
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
        for proc in processes:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    try:
        if not args.ui_only:
            api_cmd = [
                sys.executable,
                "-m",
                "uvicorn",
                "intrasocial.api:app",
                "--host",
                API_HOST,
                "--port",
                str(API_PORT),
            ]
            api_proc = subprocess.Popen(api_cmd, cwd=str(ROOT_DIR))
            processes.append(api_proc)

            if not wait_for_api(f"http://127.0.0.1:{API_PORT}"):
                print("Error: FastAPI backend did not respond in time.", file=sys.stderr)
                shutdown()
                return 1

        if not args.api_only:
            ui_cmd = [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                str(STREAMLIT_ENTRY),
                "--server.address",
                UI_HOST,
                "--server.port",
                str(UI_PORT),
                "--server.headless",
                "true",
                "--browser.gatherUsageStats",
                "false",
            ]
            ui_proc = subprocess.Popen(ui_cmd, cwd=str(ROOT_DIR))
            processes.append(ui_proc)

        print("\n============================================================")
        print("IntraSocial LAN Platform is running")
        print("------------------------------------------------------------")
        if not args.api_only:
            print(f"Web UI (Local):   http://localhost:{UI_PORT}")
            print(f"Web UI (LAN):     http://{lan_ip}:{UI_PORT}")
        if not args.ui_only:
            print(f"REST API (Local): http://localhost:{API_PORT}")
            print(f"REST API (LAN):   http://{lan_ip}:{API_PORT}")
            print(f"API Docs:         http://{lan_ip}:{API_PORT}/docs")
        print("Press Ctrl+C to stop.")
        print("============================================================\n")

        while True:
            for proc in processes:
                code = proc.poll()
                if code is not None:
                    print(f"Process exited with code {code}. Stopping remaining services.")
                    shutdown()
                    return code
            time.sleep(0.5)
    except KeyboardInterrupt:
        shutdown()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
