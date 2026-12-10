import argparse
import os
import sys
import threading
import time
import urllib.request
import webbrowser

sys.dont_write_bytecode = True

from config import Config


def _setup_logging():
    Config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    log_path = Config.DATA_DIR / "netguard_ai.log"
    if sys.stdout is None or sys.stderr is None:
        log_file = open(log_path, "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_file
        if sys.stderr is None:
            sys.stderr = log_file


_setup_logging()

import uvicorn  # noqa: E402
from app import app  # noqa: E402


def _is_already_running(url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/api/health", timeout=0.8) as resp:
            return resp.status == 200
    except Exception:
        return False


def _find_icon_path() -> str | None:
    ico_candidates = [
        Config.BUNDLE_DIR / "netguard_ai.ico",
        Config.BASE_DIR.parent / "installer" / "netguard_ai.ico",
    ]
    for ico in ico_candidates:
        if ico.exists():
            return str(ico)
    return None


def _focus_existing_window(title: str = "NetGuard AI") -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        user32 = ctypes.windll.user32
        hwnd = user32.FindWindowW(None, title)
        if not hwnd:
            return False
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        user32.SetForegroundWindow(hwnd)
        return True
    except Exception:
        return False


def _wait_for_server_ready(
    url: str,
    stop_flag: threading.Event,
    server_thread: threading.Thread,
    timeout: float = 15.0,
) -> bool:
    health_url = f"{url}/api/health"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if stop_flag.is_set() or not server_thread.is_alive():
            return False
        try:
            with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.2)
    return False


def _open_browser_when_ready(url: str, stop_flag: threading.Event | None = None):
    health_url = f"{url}/api/health"
    for _ in range(60):
        if stop_flag and stop_flag.is_set():
            return
        try:
            with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                if resp.status == 200:
                    webbrowser.open(url)
                    return
        except Exception:
            time.sleep(0.25)


def _run_desktop_webview(
    url: str,
    stop_flag: threading.Event,
    server_thread: threading.Thread,
) -> bool:
    if not _wait_for_server_ready(url, stop_flag, server_thread):
        return False

    import webview

    webview.settings["ALLOW_DOWNLOADS"] = True
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True

    from pathlib import Path

    local_app_data = os.getenv("LOCALAPPDATA")
    storage_dir = (
        Path(local_app_data) / "NetGuard AI" / "webview"
        if local_app_data
        else Config.DATA_DIR / "webview"
    )
    storage_dir.mkdir(parents=True, exist_ok=True)

    webview.create_window(
        "NetGuard AI",
        url=url,
        width=1360,
        height=860,
        min_size=(1024, 680),
        background_color="#050810",
        text_select=True,
    )

    gui = "edgechromium" if sys.platform == "win32" else None
    webview.start(
        gui=gui,
        private_mode=False,
        storage_path=str(storage_dir),
        icon=_find_icon_path(),
    )
    return True


def _run_desktop_window(
    url: str,
    server: uvicorn.Server,
    stop_flag: threading.Event,
    server_thread: threading.Thread,
):
    import tkinter as tk

    root = tk.Tk()
    root.title("NetGuard AI")
    root.geometry("440x240")
    root.resizable(False, False)
    root.configure(bg="#050810")

    # Set window icon if available
    ico_path = _find_icon_path()
    if ico_path:
        try:
            root.iconbitmap(ico_path)
        except Exception:
            pass

    title_lbl = tk.Label(
        root,
        text="NETGUARD AI",
        font=("Segoe UI", 15, "bold"),
        fg="#22d3ee",
        bg="#050810",
    )
    title_lbl.pack(pady=(18, 2))

    sub_lbl = tk.Label(
        root,
        text="Threat Detection, Correlation & Verified Response",
        font=("Segoe UI", 9),
        fg="#94a3b8",
        bg="#050810",
    )
    sub_lbl.pack()

    status_lbl = tk.Label(
        root,
        text=f"● Running locally at {url}",
        font=("Consolas", 10, "bold"),
        fg="#34d399",
        bg="#050810",
    )
    status_lbl.pack(pady=(14, 4))

    db_lbl = tk.Label(
        root,
        text=f"Database: {Config.DB_PATH}",
        font=("Consolas", 8),
        fg="#64748b",
        bg="#050810",
        wraplength=410,
    )
    db_lbl.pack(pady=(0, 14))

    btn_frame = tk.Frame(root, bg="#050810")
    btn_frame.pack(pady=4)

    tk.Button(
        btn_frame,
        text="Open Dashboard",
        command=lambda: webbrowser.open(url),
        font=("Segoe UI", 9, "bold"),
        bg="#06b6d4",
        fg="#020617",
        activebackground="#22d3ee",
        relief="flat",
        padx=14,
        pady=6,
        cursor="hand2",
    ).pack(side="left", padx=5)

    def open_data_dir():
        try:
            os.startfile(str(Config.DATA_DIR))
        except Exception:
            pass

    tk.Button(
        btn_frame,
        text="Data Folder",
        command=open_data_dir,
        font=("Segoe UI", 9, "bold"),
        bg="#0f172a",
        fg="#e2e8f0",
        activebackground="#1e293b",
        relief="flat",
        padx=12,
        pady=6,
        cursor="hand2",
    ).pack(side="left", padx=5)

    def shutdown():
        stop_flag.set()
        server.should_exit = True
        root.destroy()

    tk.Button(
        btn_frame,
        text="Stop & Exit",
        command=shutdown,
        font=("Segoe UI", 9, "bold"),
        bg="#881337",
        fg="#ffe4e6",
        activebackground="#be123c",
        relief="flat",
        padx=12,
        pady=6,
        cursor="hand2",
    ).pack(side="left", padx=5)

    def check_server_health():
        if not server_thread.is_alive() and not stop_flag.is_set():
            status_lbl.config(
                text="● Server stopped unexpectedly (check netguard_ai.log)",
                fg="#f87171",
            )
            stop_flag.set()
            return
        if not stop_flag.is_set():
            root.after(500, check_server_health)

    root.after(500, check_server_health)
    root.protocol("WM_DELETE_WINDOW", shutdown)
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(description="NetGuard AI Standalone Launcher")
    parser.add_argument("--headless", action="store_true", help="Run without desktop window")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open dashboard window or browser")
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Open dashboard in default web browser with Tkinter control window instead of native desktop window",
    )
    args = parser.parse_args()

    url = f"http://{Config.HOST}:{Config.PORT}"

    # Single-instance guard: if already running, focus existing window (or open browser) and exit cleanly
    if _is_already_running(url):
        print(f"[NetGuard AI] Already running at {url}.")
        if not args.no_browser:
            if args.browser or not _focus_existing_window("NetGuard AI"):
                webbrowser.open(url)
        return

    print(f"[NetGuard AI] Starting standalone server at {url}")
    print(f"[NetGuard AI] Local SQLite DB: {Config.DB_PATH}")

    stop_flag = threading.Event()
    uv_config = uvicorn.Config(
        app,
        host=Config.HOST,
        port=Config.PORT,
        log_level="info",
        log_config=None,
    )
    server = uvicorn.Server(uv_config)

    if args.headless:
        server.run()
        return

    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    try:
        used_webview = False
        if not args.browser and not args.no_browser:
            try:
                used_webview = _run_desktop_webview(url, stop_flag, server_thread)
            except Exception as exc:
                print(
                    f"[NetGuard AI] Desktop webview unavailable ({exc}); falling back to browser launcher."
                )

        if not used_webview:
            if not args.no_browser and server_thread.is_alive():
                threading.Thread(
                    target=_open_browser_when_ready, args=(url, stop_flag), daemon=True
                ).start()
            try:
                _run_desktop_window(url, server, stop_flag, server_thread)
            except Exception:
                # Fallback if display/Tk unavailable
                while server_thread.is_alive():
                    time.sleep(0.5)
    finally:
        stop_flag.set()
        server.should_exit = True
        server_thread.join(timeout=2.0)


if __name__ == "__main__":
    main()
