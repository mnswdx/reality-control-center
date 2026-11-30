"""
Модуль управления фоновым SSH-туннелем к панели 3x-ui (Smart Tunnel Manager).
Обеспечивает безопасный запуск, точное определение владельца порта без коллизий подстрок
и защиту от инъекции команд на Windows через PowerShell -EncodedCommand.
"""

import base64
import os
import re
import shlex
import signal
import socket
import subprocess
import time
from typing import List, Optional, Tuple
import webbrowser

from control_center.config import (
    DEFAULT_PANEL_LOCAL_PORT,
    DEFAULT_PANEL_PATH,
    DEFAULT_SSH_PORT,
    DEFAULT_VPS_IP,
    normalize_panel_path,
    validate_port,
    validate_ssh_user,
    validate_vps_host,
)

_FLAGS_WITH_ARG = {"-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"}


def _ps_single_quote(val: str) -> str:
    """Экранирует строку для одиночных кавычек PowerShell."""
    return "'" + str(val).replace("'", "''") + "'"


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
        self.vps_ip = validate_vps_host(vps_ip)
        self.panel_port = validate_port(panel_port, DEFAULT_PANEL_LOCAL_PORT, "panel_port")
        self.panel_path = normalize_panel_path(panel_path)
        self.ssh_port = validate_port(ssh_port, DEFAULT_SSH_PORT, "ssh_port")
        self.ssh_user = validate_ssh_user(ssh_user)
        self.ssh_key = ssh_key

    def is_tunnel_active(self) -> bool:
        """Проверяет, слушает ли настроенный локальный порт входящие соединения."""
        try:
            with socket.create_connection(("127.0.0.1", self.panel_port), timeout=1.0):
                return True
        except Exception:
            return False

    def _port_match_regex(self) -> re.Pattern:
        """Регулярное выражение с границами токена для точного совпадения порта (554 != 5541)."""
        return re.compile(rf"(?:^|\s)(?:-L\s*)?{self.panel_port}:(?:127\.0\.0\.1|localhost):{self.panel_port}(?:\s|$)")

    @staticmethod
    def _extract_target_from_cmdline(cmdline: str) -> Optional[str]:
        """Извлекает целевой хост из последнего destination-аргумента SSH (игнорируя '@' в путях к ключу)."""
        if not cmdline:
            return None
        try:
            tokens = shlex.split(cmdline, posix=(os.name != "nt"))
        except ValueError:
            tokens = cmdline.split()

        if tokens and tokens[0].lower().endswith(("ssh", "ssh.exe")):
            tokens = tokens[1:]

        idx = 0
        candidates: List[str] = []
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--":
                candidates.extend(tokens[idx + 1 :])
                break
            if tok in _FLAGS_WITH_ARG:
                idx += 2
                continue
            if len(tok) > 2 and tok[:2] in _FLAGS_WITH_ARG:
                idx += 1
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            candidates.append(tok)
            idx += 1

        for cand in candidates:
            clean = cand.strip().strip("\"'")
            if "@" in clean and not clean.startswith("-"):
                host_part = clean.rsplit("@", 1)[1]
                if host_part.startswith("[") and host_part.endswith("]"):
                    host_part = host_part[1:-1]
                return host_part or None
        return None

    def _list_matching_ssh_processes(self) -> Tuple[bool, List[Tuple[int, str]]]:
        """Возвращает (успех_опроса_ОС, [(pid, cmdline)]) для SSH-процессов с точным портом panel_port."""
        pattern = self._port_match_regex()
        matches: List[Tuple[int, str]] = []
        try:
            if os.name == "nt":
                ps_cmd = (
                    "Get-CimInstance Win32_Process -Filter \"Name='ssh.exe'\" | "
                    "ForEach-Object { \"$($_.ProcessId)|$($_.CommandLine)\" }"
                )
                res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=4)
                if res.returncode != 0:
                    return False, []
                for line in (res.stdout or "").splitlines():
                    if "|" not in line:
                        continue
                    pid_s, cmdline = line.split("|", 1)
                    if pid_s.strip().isdigit() and pattern.search(cmdline):
                        matches.append((int(pid_s.strip()), cmdline.strip()))
            else:
                res = subprocess.run(["pgrep", "-af", f"{self.panel_port}:127.0.0.1:{self.panel_port}"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=4)
                if res.returncode not in (0, 1):
                    return False, []
                for line in (res.stdout or "").splitlines():
                    parts = line.strip().split(None, 1)
                    if len(parts) == 2 and parts[0].isdigit() and pattern.search(parts[1]):
                        matches.append((int(parts[0]), parts[1]))
            return True, matches
        except Exception:
            return False, []

    def get_active_tunnel_target(self) -> Optional[str]:
        """Определяет IP/хост удалённого VPS, к которому сейчас поднят SSH-туннель на panel_port."""
        if not self.is_tunnel_active():
            return None
        ok, procs = self._list_matching_ssh_processes()
        if not ok or not procs:
            return None
        return self._extract_target_from_cmdline(procs[0][1])

    def _inspect_port_owner(self) -> Tuple[str, Optional[str]]:
        """Определяет состояние порта: free | self | other | foreign | unknown."""
        if not self.is_tunnel_active():
            return "free", None
        ok, procs = self._list_matching_ssh_processes()
        if not ok:
            return "unknown", None
        if not procs:
            return "foreign", None
        target = self._extract_target_from_cmdline(procs[0][1])
        if target and target != self.vps_ip:
            return "other", target
        return "self", target

    def get_panel_url(self) -> str:
        """Возвращает полный локальный URL для входа в панель без двойных слэшей."""
        clean_path = (self.panel_path or "").strip("/")
        if not clean_path:
            return f"http://127.0.0.1:{self.panel_port}/"
        return f"http://127.0.0.1:{self.panel_port}/{clean_path}/"

    def start_tunnel(self, open_browser: bool = True, switch_if_other: bool = False) -> Tuple[bool, str]:
        """Запускает фоновый процесс SSH для проброса локального порта панели."""
        state, owner = self._inspect_port_owner()
        if state == "other":
            if switch_if_other:
                ok_stop, stop_msg = self.stop_tunnel()
                if not ok_stop:
                    return False, f"Порт {self.panel_port} занят туннелем к {owner}: {stop_msg}"
            else:
                return False, f"BUSY_OTHER|{owner}|Порт {self.panel_port} сейчас занят туннелем к {owner}."
        elif state == "foreign":
            return False, f"BUSY_FOREIGN|Порт {self.panel_port} занят сторонним локальным процессом (не SSH). Смените локальный порт панели в настройках VPS."
        elif state in ("self", "unknown"):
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
        cmd.extend(["--", f"{self.ssh_user}@{self.vps_ip}"])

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
                forward_arg = f"{self.panel_port}:127.0.0.1:{self.panel_port}"
                target_arg = f"{self.ssh_user}@{self.vps_ip}"
                ps_script = "\n".join([
                    f"$Host.UI.RawUI.WindowTitle = {_ps_single_quote(f'SSH-туннель {self.vps_ip}:{self.panel_port}')}",
                    f"Write-Host {_ps_single_quote(f'Введите пароль от {self.vps_ip} и НЕ закрывайте это окно, пока работаете с 3x-ui')}",
                    (
                        "& ssh -N "
                        f"-L {_ps_single_quote(forward_arg)} "
                        f"-p {self.ssh_port} "
                        "-o StrictHostKeyChecking=accept-new "
                        "-o PubkeyAuthentication=no "
                        "-o PreferredAuthentications=password,keyboard-interactive "
                        f"-- {_ps_single_quote(target_arg)}"
                    ),
                    "if ($LASTEXITCODE -ne 0) { Read-Host 'Ошибка подключения. Нажмите Enter для закрытия' }",
                ])
                encoded = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
                subprocess.Popen(
                    ["powershell", "-NoProfile", "-EncodedCommand", encoded],
                    creationflags=subprocess.CREATE_NEW_CONSOLE,
                )
                return False, f"NEEDS_PASSWORD|Открыто окно SSH-входа для {self.vps_ip}. Введите пароль от сервера — панель откроется автоматически."

            return False, f"Не удалось поднять туннель на порт {self.panel_port}. Настройте SSH-ключ или проверьте доступность сервера."

        except Exception as e:
            return False, f"Ошибка при запуске SSH-туннеля: {e}"

    def stop_tunnel(self) -> Tuple[bool, str]:
        """Завершает только те процессы SSH, которые пробрасывают ровно локальный порт panel_port."""
        if not self.is_tunnel_active():
            return True, "Туннель уже отключён."

        try:
            ok, procs = self._list_matching_ssh_processes()
            pids = [pid for pid, _ in procs]
            if not pids:
                if ok:
                    return False, f"Порт {self.panel_port} занят сторонним процессом (не SSH-туннелем)."
                return False, f"Не удалось определить процесс-владелец порта {self.panel_port}."

            if os.name == "nt":
                pid_list = ",".join(str(p) for p in pids)
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", f"Stop-Process -Id {pid_list} -Force"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                )
                time.sleep(0.5)
                if not self.is_tunnel_active():
                    return True, "Туннель успешно остановлен."
                return False, f"Порт {self.panel_port} всё ещё занят. {res.stderr.strip()}"

            for pid in pids:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
            time.sleep(0.3)
            if not self.is_tunnel_active():
                return True, "Туннель остановлен."
            return False, f"Не удалось освободить порт {self.panel_port}."
        except Exception as e:
            return False, f"Ошибка при остановке туннеля: {e}"

    def open_browser(self):
        """Открывает страницу админки 3x-ui в браузере по умолчанию."""
        webbrowser.open(self.get_panel_url())
