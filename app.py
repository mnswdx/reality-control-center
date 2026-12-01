#!/usr/bin/env python3
"""
Точка входа для веб-приложения Reality Control Center.
По умолчанию использует постоянный порт 18765 и не запускает дубль сервера, если панель уже работает.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import List, Optional
import urllib.request
import webbrowser

DEFAULT_WEB_PORT = 18765

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    os.system("")

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from control_center.web_server import create_server


def _find_app_browser() -> str:
    """Ищет Brave, Edge или Chrome для опционального запуска в режиме --app."""
    candidates = []
    if sys.platform == "win32":
        candidates = [
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ]
    elif sys.platform == "darwin":
        candidates = [
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
    else:
        candidates = ["brave-browser", "google-chrome", "chromium", "chromium-browser", "microsoft-edge"]

    for path in candidates:
        if os.path.isabs(path):
            if os.path.exists(path):
                return path
        else:
            found = shutil.which(path)
            if found:
                return found
    return ""


def _is_panel_already_running(port: int) -> bool:
    """Проверяет, отвечает ли на этом порту запущенный экземпляр Reality Control Center."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/api/ping", timeout=1.2) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return bool(data.get("ok") and data.get("app") == "reality-control-center")
    except Exception:
        return False


def _open_url_in_browser(url: str, app_mode: bool = False) -> None:
    if app_mode:
        browser = _find_app_browser()
        if browser:
            try:
                subprocess.Popen([browser, f"--app={url}", "--window-size=1280,840"])
                return
            except Exception:
                pass
    webbrowser.open(url)


def main(argv: Optional[List[str]] = None):
    """Запускает веб-приложение Reality Control Center."""
    parser = argparse.ArgumentParser(description="Reality Control Center — Web Console для VLESS-REALITY VPS")
    parser.add_argument("--port", type=int, default=None, help=f"Локальный TCP-порт (по умолчанию {DEFAULT_WEB_PORT})")
    parser.add_argument("--app", action="store_true", help="Открыть в отдельном app-окне браузера без панели вкладок")
    parser.add_argument("--no-open", action="store_true", help="Не открывать браузер автоматически")
    args, _ = parser.parse_known_args(argv)

    explicit_port = args.port is not None
    preferred_port = DEFAULT_WEB_PORT if args.port is None else int(args.port)
    if preferred_port < 1 or preferred_port > 65535:
        parser.error("--port должен быть в диапазоне от 1 до 65535")

    if _is_panel_already_running(preferred_port):
        url = f"http://127.0.0.1:{preferred_port}/"
        print("=======================================================")
        print(f"   Reality Control Center уже запущен: {url}")
        print("=======================================================")
        if not args.no_open:
            _open_url_in_browser(url, app_mode=args.app)
        return

    try:
        app = create_server(Path(current_dir), port=preferred_port)
    except OSError:
        app = create_server(Path(current_dir), port=0)
        if explicit_port:
            print(f"[!] Указанный порт {preferred_port} занят другим процессом. Панель запущена на свободном порту {app.port}.")
        else:
            print(f"[!] Порт {preferred_port} занят другим приложением. Панель запущена на свободном порту {app.port}.")

    url = f"http://127.0.0.1:{app.port}/"

    print("=======================================================")
    print("   Reality Control Center запущен на вашем ПК")
    print(f"   Откройте в браузере: {url}")
    print("   Для остановки нажмите Ctrl+C или кнопку «Выключить сервер» в панели.")
    print("=======================================================")

    if not args.no_open:
        _open_url_in_browser(url, app_mode=args.app)

    try:
        app.httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if app.httpd:
            app.httpd.server_close()


if __name__ == "__main__":
    main()
