"""
Модуль управления фоновым SSH-туннелем к панели 3x-ui (Smart Tunnel Manager).
Позволяет поднимать, отслеживать владельца порта и безопасно завершать нужный SSH-туннель.
"""

import os
import re
import socket
import subprocess
import time
from typing import Optional, Tuple
import webbrowser

from control_center.config import (
    DEFAULT_PANEL_LOCAL_PORT,
    DEFAULT_PANEL_PATH,
    DEFAULT_SSH_PORT,
    DEFAULT_VPS_IP,
)


class TunnelManager:
    """Управление безопасным пробросом портов панели 3x-ui через SSH."""

    def __init__(
        self,
        vps_ip: str = DEFAULT_VPS_IP,
        panel_port: int = DEFAULT_PANEL_LOCAL_PORT,
        panel_path: str = DEFAULT_PANEL_PATH,
        ssh_port: int = DEFAULT_SSH_PORT,
        ssh_user: str = "root",
        ssh_key: Optional[str] = None,
    ):
        self.vps_ip = vps_ip
        self.panel_port = int(panel_port)
        self.panel_path = panel_path
        self.ssh_port = int(ssh_port)
        self.ssh_user = ssh_user
        self.ssh_key = ssh_key

    def is_tunnel_active(self) -> bool:
        """Проверяет, слушает ли настроенный локальный порт входящие соединения."""
        try:
            with socket.create_connection(("127.0.0.1", self.panel_port), timeout=1.0):
                return True
        except Exception:
            return False

    def get_active_tunnel_target(self) -> Optional[str]:
        """Определяет IP/хост удалённого VPS, к которому сейчас поднят SSH-туннель на panel_port."""
        if not self.is_tunnel_active():
            return None
        target_arg = f"-L {self.panel_port}:127.0.0.1:{self.panel_port}"
        try:
            if os.name == "nt":
                ps_cmd = (
                    "Get-CimInstance Win32_Process -Filter \"Name='ssh.exe'\" | "
                    f"Where-Object {{ $_.CommandLine -like '*{target_arg}*' }} | "
                    "Select-Object -First 1 -ExpandProperty CommandLine"
                )
                res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=3)
                cmdline = (res.stdout or "").strip()
            else:
                res = subprocess.run(["pgrep", "-af", f"{self.panel_port}:127.0.0.1:{self.panel_port}"], capture_output=True, text=True, timeout=3)
                cmdline = (res.stdout or "").strip()
            m = re.search(r"[^\s@]+@([A-Za-z0-9._-]+)", cmdline)
            return m.group(1) if m else None
        except Exception:
            return None

    def get_panel_url(self) -> str:
        """Возвращает полный локальный URL для входа в панель без двойных слэшей."""
        clean_path = (self.panel_path or "").strip("/")
        if not clean_path:
            return f"http://127.0.0.1:{self.panel_port}/"
        return f"http://127.0.0.1:{self.panel_port}/{clean_path}/"

    def start_tunnel(self, open_browser: bool = True, switch_if_other: bool = False) -> Tuple[bool, str]:
        """
        Запускает фоновый процесс SSH для проброса локального порта панели:
        ssh -N -L <panel_port>:127.0.0.1:<panel_port> user@<VPS_IP>
        """
        if self.is_tunnel_active():
            owner = self.get_active_tunnel_target()
            if owner and owner != self.vps_ip:
                if switch_if_other:
                    ok_stop, stop_msg = self.stop_tunnel()
                    if not ok_stop:
                        return False, f"Порт {self.panel_port} занят туннелем к {owner}: {stop_msg}"
                else:
                    return False, f"BUSY_OTHER|{owner}|Порт {self.panel_port} сейчас занят туннелем к {owner}."
            else:
                msg = f"Туннель уже активен и слушает порт {self.panel_port}."
                if open_browser:
                    self.open_browser()
                return True, msg

        cmd = [
            "ssh",
            "-N",
            "-L", f"{self.panel_port}:127.0.0.1:{self.panel_port}",
            "-p", str(self.ssh_port),
            "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "BatchMode=yes",
        ]
        if self.ssh_key and os.path.exists(self.ssh_key):
            cmd.extend(["-i", self.ssh_key, "-o", "IdentitiesOnly=yes"])
        cmd.append(f"{self.ssh_user}@{self.vps_ip}")

        try:
            creationflags = 0
            if os.name == "nt":
                creationflags = subprocess.CREATE_NEW_PROCESS_GROUP | 0x00000008  # DETACHED_PROCESS

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )

            for _ in range(7):
                if proc.poll() is not None:
                    break
                time.sleep(0.5)
                if self.is_tunnel_active():
                    if open_browser:
                        self.open_browser()
                    return True, f"Туннель успешно поднят! Панель доступна на {self.get_panel_url()}"

            if os.name == "nt":
                cmd_args = [
                    "cmd", "/c",
                    "title", f"SSH-туннель {self.vps_ip}:{self.panel_port}", "&&",
                    "echo", f"Введите пароль root от {self.vps_ip} и НЕ закрывайте это окно, пока работаете с 3x-ui", "&&",
                    "ssh", "-N",
                    "-L", f"{self.panel_port}:127.0.0.1:{self.panel_port}",
                    "-p", str(self.ssh_port),
                    "-o", "StrictHostKeyChecking=accept-new",
                    "-o", "PubkeyAuthentication=no",
                    "-o", "PreferredAuthentications=password,keyboard-interactive",
                    f"{self.ssh_user}@{self.vps_ip}",
                    "&", "if", "errorlevel", "1", "(", "pause", ")",
                ]
                subprocess.Popen(cmd_args, creationflags=subprocess.CREATE_NEW_CONSOLE)
                return False, f"NEEDS_PASSWORD|Открыто окно SSH-входа для {self.vps_ip}. Введите пароль от сервера — панель откроется автоматически."

            return False, f"Не удалось поднять туннель на порт {self.panel_port}. Настройте SSH-ключ или проверьте доступность сервера."

        except Exception as e:
            return False, f"Ошибка при запуске SSH-туннеля: {str(e)}"

    def stop_tunnel(self) -> Tuple[bool, str]:
        """Завершает фоновый процесс SSH, пробрасывающий именно локальный порт панели."""
        if not self.is_tunnel_active():
            return True, "Туннель уже отключён."

        try:
            if os.name == "nt":
                target_arg = f"-L {self.panel_port}:127.0.0.1:{self.panel_port}"
                ps_cmd = (
                    f"Get-CimInstance Win32_Process -Filter \"Name='ssh.exe'\" | "
                    f"Where-Object {{ $_.CommandLine -like '*{target_arg}*' }} | "
                    f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
                )
                res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=5)
                time.sleep(0.5)
                if not self.is_tunnel_active():
                    return True, "Туннель успешно остановлен."
                return False, f"Порт {self.panel_port} всё ещё занят внешним процессом. {res.stderr.strip()}"
            else:
                subprocess.run(["pkill", "-f", f"{self.panel_port}:127.0.0.1:{self.panel_port}"], check=False)
                time.sleep(0.3)
                if not self.is_tunnel_active():
                    return True, "Туннель остановлен."
                return False, f"Не удалось освободить порт {self.panel_port}."
        except Exception as e:
            return False, f"Ошибка при остановке туннеля: {str(e)}"

    def open_browser(self):
        """Открывает страницу админки 3x-ui в браузере по умолчанию."""
        webbrowser.open(self.get_panel_url())
