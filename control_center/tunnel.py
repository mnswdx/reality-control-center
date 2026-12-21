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
import sys
import threading
import time
from typing import Any, List, Optional, Tuple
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
_NET_ERR_MARKERS = (
    "connection timed out",
    "operation timed out",
    "timed out",
    "connection refused",
    "no route to host",
    "network is unreachable",
    "could not resolve",
    "name or service not known",
    "connection reset",
    "kex_exchange_identification",
)
_AUTH_ERR_MARKERS = (
    "permission denied",
    "authentication failed",
    "too many authentication failures",
    "publickey",
    "keyboard-interactive",
)
_DETACHED_TUNNEL_PROCS: List[Any] = []


def _track_detached_proc(proc: Any) -> None:
    """Хранит ссылки на живые фоновые процессы и очищает завершившиеся (предотвращает ResourceWarning)."""
    _DETACHED_TUNNEL_PROCS[:] = [
        p for p in _DETACHED_TUNNEL_PROCS if getattr(p, "poll", lambda: 0)() is None
    ]
    if getattr(proc, "poll", lambda: 0)() is None:
        _DETACHED_TUNNEL_PROCS.append(proc)


def _ps_single_quote(val: str) -> str:
    """Экранирует строку для одиночных кавычек PowerShell."""
    return "'" + str(val).replace("'", "''") + "'"


class TunnelManager:
    """Управление безопасным пробросом портов панели 3x-ui через SSH (локальный порт отделён от webPort VPS)."""

    def __init__(
        self,
        vps_ip: str = DEFAULT_VPS_IP,
        panel_port: int = DEFAULT_PANEL_LOCAL_PORT,
        panel_path: str = DEFAULT_PANEL_PATH,
        ssh_port: int = DEFAULT_SSH_PORT,
        ssh_user: str = "root",
        ssh_key: Optional[str] = None,
        local_port: Optional[int] = None,
    ):
        self.vps_ip = validate_vps_host(vps_ip)
        self.panel_port = validate_port(panel_port, DEFAULT_PANEL_LOCAL_PORT, "panel_port")
        self.local_port = validate_port(local_port, self.panel_port, "local_port") if local_port else self.panel_port
        self.panel_path = normalize_panel_path(panel_path)
        self.ssh_port = validate_port(ssh_port, DEFAULT_SSH_PORT, "ssh_port")
        self.ssh_user = validate_ssh_user(ssh_user)
        self.ssh_key = ssh_key

    def is_tunnel_active(self) -> bool:
        """Проверяет, слушает ли настроенный локальный порт входящие соединения."""
        try:
            with socket.create_connection(("127.0.0.1", self.local_port), timeout=1.0):
                return True
        except Exception:
            return False

    @staticmethod
    def _find_free_local_port(start_port: int) -> Optional[int]:
        """Подбирает свободный локальный порт на 127.0.0.1 при конфликте с посторонним процессом."""
        candidates = list(range(max(1025, start_port + 1), min(65536, start_port + 30))) + [0]
        for cand in candidates:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                try:
                    if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    s.bind(("127.0.0.1", cand))
                    return int(s.getsockname()[1])
                except OSError:
                    continue
        return None

    def _port_match_regex(self) -> re.Pattern:
        """Регулярное выражение с границами токена для точного совпадения локального порта (554 != 5541)."""
        return re.compile(
            rf'(?:^|\s)["\']?(?:-L["\']?\s*["\']?)?(?:127\.0\.0\.1:|localhost:|\[::1\]:)?{self.local_port}:(?:127\.0\.0\.1|localhost):\d+["\']?(?:\s|$)'
        )

    @staticmethod
    def _extract_target_from_cmdline(cmdline: str) -> Optional[str]:
        """Извлекает целевой хост из последнего destination-аргумента SSH (игнорируя '@' в путях к ключу и бинарнику)."""
        if not cmdline:
            return None
        try:
            raw_tokens = shlex.split(cmdline, posix=(os.name != "nt"))
        except ValueError:
            raw_tokens = cmdline.split()

        tokens = [t.strip().strip("\"'") for t in raw_tokens if t.strip()]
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

        for cand in reversed(candidates):
            clean = cand.strip().strip("\"'")
            if "@" in clean and not clean.startswith("-"):
                host_part = clean.rsplit("@", 1)[1]
                if host_part.startswith("[") and host_part.endswith("]"):
                    host_part = host_part[1:-1]
                return host_part or None
        return None

    @staticmethod
    def _is_ssh_command(cmdline: str) -> bool:
        """Проверяет, что исполняемый файл команды является именно клиентом ssh."""
        if not cmdline:
            return False
        try:
            tokens = shlex.split(cmdline, posix=(os.name != "nt"))
        except ValueError:
            tokens = cmdline.split()
        if not tokens:
            return False
        exe_name = os.path.basename(tokens[0].strip().strip("\"'")).lower()
        return exe_name in ("ssh", "ssh.exe")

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
            elif sys.platform == "darwin":
                # На macOS pgrep -af не печатает аргументы командной строки, поэтому используем BSD ps
                res = subprocess.run(
                    ["ps", "-axo", "pid=,command="],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=4,
                )
                if res.returncode != 0:
                    return False, []
                for line in (res.stdout or "").splitlines():
                    parts = line.strip().split(None, 1)
                    if len(parts) == 2 and parts[0].isdigit() and self._is_ssh_command(parts[1]) and pattern.search(parts[1]):
                        matches.append((int(parts[0]), parts[1]))
            else:
                res = subprocess.run(
                    ["pgrep", "-af", f"{self.local_port}:"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=4,
                )
                if res.returncode not in (0, 1):
                    return False, []
                for line in (res.stdout or "").splitlines():
                    parts = line.strip().split(None, 1)
                    if len(parts) == 2 and parts[0].isdigit() and self._is_ssh_command(parts[1]) and pattern.search(parts[1]):
                        matches.append((int(parts[0]), parts[1]))
            return True, matches
        except Exception:
            return False, []

    def get_active_tunnel_target(self) -> Optional[str]:
        """Определяет IP/хост удалённого VPS, к которому сейчас поднят SSH-туннель на local_port."""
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
            return f"http://127.0.0.1:{self.local_port}/"
        return f"http://127.0.0.1:{self.local_port}/{clean_path}/"

    def start_tunnel(self, open_browser: bool = True, switch_if_other: bool = False) -> Tuple[bool, str]:
        """Запускает фоновый процесс SSH для проброса локального порта панели."""
        state, owner = self._inspect_port_owner()
        reassigned_note = ""
        if state == "other":
            if switch_if_other:
                ok_stop, stop_msg = self.stop_tunnel()
                if not ok_stop:
                    return False, f"Порт {self.local_port} занят туннелем к {owner}: {stop_msg}"
            else:
                return False, f"BUSY_OTHER|{owner}|Порт {self.local_port} сейчас занят туннелем к {owner}."
        elif state == "foreign":
            orig_port = self.local_port
            alt_port = self._find_free_local_port(orig_port)
            if not alt_port:
                return (
                    False,
                    f"BUSY_FOREIGN|Локальный порт {orig_port} занят сторонним процессом (не SSH). "
                    f"Освободите его или смените локальный порт проброса (удалённый webPort {self.panel_port} на VPS менять не нужно).",
                )
            self.local_port = alt_port
            reassigned_note = f"Локальный порт {orig_port} был занят — автоматически выбран свободный {alt_port}. "
        elif state == "self":
            msg = f"Туннель уже активен и слушает порт {self.local_port}."
            if open_browser:
                self.open_browser()
            return True, msg
        elif state == "unknown":
            return (
                False,
                f"Локальный порт {self.local_port} уже занят, но определить процесс-владелец не удалось.",
            )

        cmd = [
            "ssh",
            "-N",
            "-L", f"127.0.0.1:{self.local_port}:127.0.0.1:{self.panel_port}",
            "-p", str(self.ssh_port),
            "-o", "ConnectTimeout=5",
            "-o", "ExitOnForwardFailure=yes",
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

            err_chunks: List[bytes] = []
            err_lock = threading.Lock()
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )

            def _drain_stderr(stream: Any) -> None:
                if stream is None:
                    return
                total = 0
                try:
                    while True:
                        chunk = stream.read(1024)
                        if not chunk:
                            break
                        if total < 8192:
                            with err_lock:
                                err_chunks.append(chunk[: max(0, 8192 - total)])
                            total += len(chunk)
                except Exception:
                    pass
                finally:
                    try:
                        stream.close()
                    except Exception:
                        pass

            drain_th = threading.Thread(target=_drain_stderr, args=(getattr(proc, "stderr", None),), daemon=True)
            drain_th.start()

            # Ждём до 6 сек (12 x 0.5s), чтобы превысить ConnectTimeout=5 и не конфликтовать с окном пароля
            for _ in range(12):
                if proc.poll() is not None:
                    break
                time.sleep(0.5)
                if self.is_tunnel_active():
                    _track_detached_proc(proc)
                    if open_browser:
                        self.open_browser()
                    return True, f"{reassigned_note}Туннель успешно поднят! Панель доступна на {self.get_panel_url()}"

            # Останавливаем недозапущенный фоновый процесс, чтобы исключить гонку за порт/ключи
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.5)

            drain_th.join(timeout=1.0)
            with err_lock:
                err_text = b"".join(err_chunks).decode("utf-8", errors="replace").strip()

            err_low = err_text.lower()
            last_err_line = err_text.splitlines()[-1].strip() if err_text else ""
            is_host_key_err = (
                "host key verification failed" in err_low
                or "remote host identification has changed" in err_low
            )
            is_auth_err = any(m in err_low for m in _AUTH_ERR_MARKERS)
            is_net_err = any(m in err_low for m in _NET_ERR_MARKERS) and not is_auth_err

            if is_host_key_err:
                return False, f"Ошибка проверки ключа сервера SSH (Host key): {last_err_line}"
            if is_net_err:
                return False, f"Сетевая ошибка SSH к {self.vps_ip}:{self.ssh_port}: {last_err_line}"

            if os.name == "nt" and is_auth_err:
                forward_arg = f"127.0.0.1:{self.local_port}:127.0.0.1:{self.panel_port}"
                target_arg = f"{self.ssh_user}@{self.vps_ip}"
                ps_script = "\n".join([
                    f"$Host.UI.RawUI.WindowTitle = {_ps_single_quote(f'SSH-туннель {self.vps_ip}:{self.local_port}')}",
                    f"Write-Host {_ps_single_quote(f'Введите пароль от {self.vps_ip} и НЕ закрывайте это окно, пока работаете с 3x-ui')}",
                    (
                        "& ssh -N "
                        f"-L {_ps_single_quote(forward_arg)} "
                        f"-p {self.ssh_port} "
                        "-o ExitOnForwardFailure=yes "
                        "-o StrictHostKeyChecking=accept-new "
                        "-o PubkeyAuthentication=no "
                        "-o PreferredAuthentications=password,keyboard-interactive "
                        f"-- {_ps_single_quote(target_arg)}"
                    ),
                    "if ($LASTEXITCODE -ne 0) { Read-Host 'Ошибка подключения. Нажмите Enter для закрытия' }",
                ])
                encoded = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
                ps_proc = subprocess.Popen(
                    ["powershell", "-NoProfile", "-EncodedCommand", encoded],
                    creationflags=subprocess.CREATE_NEW_CONSOLE,
                )
                _track_detached_proc(ps_proc)
                return (
                    False,
                    f"NEEDS_PASSWORD|{reassigned_note}Открыто окно SSH-входа для {self.vps_ip}. "
                    f"Введите пароль от сервера, а затем откройте панель по кнопке.",
                )

            detail = last_err_line or "Настройте SSH-ключ или проверьте доступность сервера."
            return False, f"Не удалось поднять туннель на порт {self.local_port}: {detail}"

        except Exception as e:
            return False, f"Ошибка при запуске SSH-туннеля: {e}"

    def stop_tunnel(self) -> Tuple[bool, str]:
        """Завершает только те процессы SSH, которые пробрасывают ровно локальный порт local_port."""
        if not self.is_tunnel_active():
            return True, "Туннель уже отключён."

        try:
            ok, procs = self._list_matching_ssh_processes()
            pids = [pid for pid, _ in procs]
            if not pids:
                if ok:
                    return False, f"Порт {self.local_port} занят сторонним процессом (не SSH-туннелем)."
                return False, f"Не удалось определить процесс-владелец порта {self.local_port}."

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
                return False, f"Порт {self.local_port} всё ещё занят. {res.stderr.strip()}"

            for pid in pids:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
            time.sleep(0.3)
            if not self.is_tunnel_active():
                return True, "Туннель остановлен."
            return False, f"Не удалось освободить порт {self.local_port}."
        except Exception as e:
            return False, f"Ошибка при остановке туннеля: {e}"

    def open_browser(self):
        """Открывает страницу админки 3x-ui в браузере по умолчанию."""
        webbrowser.open(self.get_panel_url())
