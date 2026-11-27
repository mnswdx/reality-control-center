"""
Модуль управления фоновым SSH-туннелем к панели 3x-ui (Smart Tunnel Manager).
Позволяет поднимать, отслеживать статус и безопасно завершать туннель в Windows.
"""

import subprocess
import socket
import time
import webbrowser
import os
from typing import Tuple, Optional

from control_center.config import (
    DEFAULT_VPS_IP,
    DEFAULT_PANEL_LOCAL_PORT,
    DEFAULT_PANEL_PATH,
    DEFAULT_SSH_PORT
)

class TunnelManager:
    """Управление безопасным пробросом портов панели 3x-ui через SSH"""

    def __init__(
        self,
        vps_ip: str = DEFAULT_VPS_IP,
        panel_port: int = DEFAULT_PANEL_LOCAL_PORT,
        panel_path: str = DEFAULT_PANEL_PATH,
        ssh_port: int = DEFAULT_SSH_PORT,
        ssh_user: str = "root",
        ssh_key: Optional[str] = None
    ):
        self.vps_ip = vps_ip
        self.panel_port = panel_port
        self.panel_path = panel_path
        self.ssh_port = ssh_port
        self.ssh_user = ssh_user
        self.ssh_key = ssh_key

    def is_tunnel_active(self) -> bool:
        """Проверяет, слушает ли настроенный локальный порт входящие соединения"""
        try:
            with socket.create_connection(("127.0.0.1", self.panel_port), timeout=1.0):
                return True
        except Exception:
            return False

    def get_panel_url(self) -> str:
        """Возвращает полный локальный URL для входа в панель"""
        clean_path = self.panel_path.strip("/")
        return f"http://127.0.0.1:{self.panel_port}/{clean_path}/"

    def start_tunnel(self, open_browser: bool = True) -> Tuple[bool, str]:
        """
        Запускает фоновый процесс SSH для проброса локального порта панели:
        ssh -N -L <panel_port>:127.0.0.1:<panel_port> root@<VPS_IP>
        """
        if self.is_tunnel_active():
            msg = f"Туннель уже активен и слушает порт {self.panel_port}."
            if open_browser:
                self.open_browser()
            return True, msg

        cmd = [
            "ssh",
            "-N",  # Не выполнять удалённые команды (только форвардинг)
            "-L", f"{self.panel_port}:127.0.0.1:{self.panel_port}",
            "-p", str(self.ssh_port),
            "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "BatchMode=yes",
        ]
        if self.ssh_key:
            cmd.extend(["-i", self.ssh_key])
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
                creationflags=creationflags
            )

            # Ожидаем инициализации сокета туннеля (до 3.5 секунд)
            for _ in range(7):
                if proc.poll() is not None:
                    break
                time.sleep(0.5)
                if self.is_tunnel_active():
                    if open_browser:
                        self.open_browser()
                    return True, f"Туннель успешно поднят! Панель доступна на {self.get_panel_url()}"

            # Если беспарольный вход не прошёл, открываем отдельное консольное окно для ввода пароля
            if os.name == "nt":
                cmd_args = [
                    "cmd", "/c",
                    "title", f"SSH-туннель {self.vps_ip}:{self.panel_port}", "&&",
                    "echo", f"Введите пароль root от {self.vps_ip} и НЕ закрывайте это окно, пока работаете с 3x-ui", "&&",
                    "ssh", "-N",
                    "-L", f"{self.panel_port}:127.0.0.1:{self.panel_port}",
                    "-p", str(self.ssh_port),
                    "-o", "StrictHostKeyChecking=accept-new",
                ]
                if self.ssh_key:
                    cmd_args.extend(["-i", self.ssh_key])
                cmd_args.extend([
                    f"{self.ssh_user}@{self.vps_ip}",
                    "&", "if", "errorlevel", "1", "(", "pause", ")",
                ])
                subprocess.Popen(cmd_args, creationflags=subprocess.CREATE_NEW_CONSOLE)
                return False, f"NEEDS_PASSWORD|Открыто окно SSH-входа для {self.vps_ip}. Введите пароль от сервера — панель откроется автоматически."

            return False, f"Не удалось поднять туннель на порт {self.panel_port}. Настройте SSH-ключ или проверьте доступность сервера."

        except Exception as e:
            return False, f"Ошибка при запуске SSH-туннеля: {str(e)}"

    def stop_tunnel(self) -> Tuple[bool, str]:
        """Завершает фоновый процесс SSH, пробрасывающий именно локальный порт панели"""
        if not self.is_tunnel_active():
            return True, "Туннель уже отключён."

        try:
            if os.name == "nt":
                # Точечно завершаем только ssh.exe с нужным -L <port>:127.0.0.1:<port>, не трогая другие SSH-сессии
                target_arg = f"-L {self.panel_port}:127.0.0.1:{self.panel_port}"
                ps_cmd = (
                    f"Get-CimInstance Win32_Process -Filter \"Name='ssh.exe'\" | "
                    f"Where-Object {{ $_.CommandLine -like '*{target_arg}*' }} | "
                    f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
                )
                res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True)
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
        """Открывает страницу админки 3x-ui в браузере по умолчанию"""
        url = self.get_panel_url()
        webbrowser.open(url)
