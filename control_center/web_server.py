"""
Локальный веб-сервер (127.0.0.1) для панели управления Reality Control Center.
Обеспечивает REST API поверх модулей control_center/* с защитой от DNS Rebinding,
строгой проверкой Host/Origin, сессионным X-Radar-Token и валидацией входных параметров.
"""

from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, urlparse, urlsplit

from control_center import __version__
from control_center.config import (
    ConfigCorruptError,
    DEFAULT_ACTIVE_DONOR,
    DEFAULT_PANEL_LOCAL_PORT,
    DEFAULT_PANEL_PATH,
    DEFAULT_SSH_PORT,
    DEFAULT_VPS_PORT,
    REGIONAL_CANDIDATES,
    ServerProfile,
    delete_server,
    get_candidates_by_region,
    load_servers,
    normalize_panel_path,
    select_active_server,
    upsert_server,
    validate_active_donor,
    validate_port,
)
from control_center.routing import generate_happ_turbo_link
from control_center.scanner import RealityScanner
from control_center.sentinel import VpsSentinel
from control_center.tunnel import TunnelManager
from control_center import vps_ops

MAX_JSON_BODY_BYTES = 2 * 1024 * 1024
_TRUSTED_LOCAL_HOSTNAMES = {"127.0.0.1", "localhost", "::1"}


class _HttpInputError(Exception):
    """Ошибка разбора входного HTTP-запроса (400 / 411 / 413)."""

    def __init__(self, status: int, message: str, close_conn: bool = True):
        super().__init__(message)
        self.status = int(status)
        self.message = message
        self.close_conn = close_conn


def _find_free_port(preferred: int = 18765) -> int:
    """Подбирает свободный локальный TCP-порт на 127.0.0.1."""
    for candidate in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                s.bind(("127.0.0.1", candidate))
                return int(s.getsockname()[1])
            except OSError:
                continue
    return preferred


def _slugify_server_id(raw_ip: str, existing_ids: set) -> str:
    """Генерирует уникальный читаемый идентификатор сервера."""
    base = re.sub(r"[^a-zA-Z0-9_-]", "-", (raw_ip or "server").strip()).strip("-") or "server"
    candidate = f"srv-{base}"
    if candidate not in existing_ids:
        return candidate
    idx = 2
    while f"{candidate}-{idx}" in existing_ids:
        idx += 1
    return f"{candidate}-{idx}"


_BACKGROUND_OPENERS: List[subprocess.Popen] = []
_OPENERS_LOCK = threading.Lock()


def _reject_json_constant(val: str) -> Any:
    """Отклоняет нестандартные JSON-константы NaN, Infinity и -Infinity."""
    raise ValueError(f"Недопустимая JSON-константа: {val}")


def _client_op_error_status(res: Dict[str, Any]) -> Optional[int]:
    """Определяет HTTP-статус для предсказуемых ошибок клиентских операций VPS."""
    if res.get("ok"):
        return None
    err = str(res.get("error", ""))
    err_low = err.lower()
    if (
        "имя клиента" in err_low
        or any(m in err for m in ("должна быть", "должен быть", "Некорректное"))
    ):
        return int(HTTPStatus.BAD_REQUEST)
    if "не найден" in err_low:
        return int(HTTPStatus.NOT_FOUND)
    if "уже существует" in err_low or "последнего единственного" in err_low:
        return int(HTTPStatus.CONFLICT)
    return None


def _open_uri_os(uri: str) -> None:
    """Кроссплатформенно открывает URI или локальный каталог без шелла и проверяет сбой запуска."""
    if os.name == "nt":
        os.startfile(uri)  # type: ignore[attr-defined]
    else:
        opener = "open" if sys.platform == "darwin" else "xdg-open"
        proc = subprocess.Popen(
            [opener, uri],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Подчищаем завершившиеся процессы, чтобы не копить ссылки
        with _OPENERS_LOCK:
            _BACKGROUND_OPENERS[:] = [p for p in _BACKGROUND_OPENERS if p.poll() is None]
        try:
            rc = proc.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            with _OPENERS_LOCK:
                _BACKGROUND_OPENERS.append(proc)
            return
        if rc != 0:
            raise RuntimeError(f"Утилита '{opener}' завершилась с кодом {rc} (нет зарегистрированного обработчика).")


def _is_trusted_host_header(host_header: str, expected_port: int) -> bool:
    """Защита от DNS Rebinding: разрешает только локальные Host без пути/userinfo и с совпадением порта (с учётом :80)."""
    raw = (host_header or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return False
    try:
        parsed = urlsplit(f"//{raw}")
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return False
    if parsed.path or parsed.query or parsed.fragment or parsed.username is not None or parsed.password is not None:
        return False
    if hostname not in _TRUSTED_LOCAL_HOSTNAMES:
        return False
    eff_port = port if port is not None else 80
    if expected_port > 0 and eff_port != expected_port:
        return False
    return True


def _is_trusted_origin_header(raw_url: str, expected_port: int) -> bool:
    """Проверяет заголовки Origin/Referer на совпадение с локальным origin панели и портом (с учётом :80/:443)."""
    raw = (raw_url or "").strip()
    if not raw or raw.lower() == "null":
        return False
    try:
        parsed = urlsplit(raw)
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if scheme not in ("http", "https") or hostname not in _TRUSTED_LOCAL_HOSTNAMES:
        return False
    eff_port = port if port is not None else (443 if scheme == "https" else 80)
    if expected_port > 0 and eff_port != expected_port:
        return False
    return True


def _parse_strict_bool(val: Any, default: Optional[bool] = None, field_name: str = "flag") -> bool:
    """Строго преобразует bool без ловушки bool('false') == True."""
    if val is None:
        if default is not None:
            return default
        raise ValueError(f"Поле '{field_name}' обязательно.")
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
    raise ValueError(f"Поле '{field_name}' должно быть логическим (true/false).")


class ControlCenterApp:
    """Состояние локального веб-приложения и управляемый ThreadingHTTPServer."""

    def __init__(self, repo_root: Path):
        self.repo_root = Path(repo_root)
        self.static_dir = self.repo_root / "control_center" / "static"
        self.backups_dir = self.repo_root / "backups"
        self.token = secrets.token_urlsafe(24)
        self.port: int = 0
        self.httpd: Optional[ThreadingHTTPServer] = None
        self.lock = threading.Lock()
        self.server_cache: Dict[str, Dict[str, Any]] = {}
        self.tunnel_local_ports: Dict[str, int] = {}
        self.happ_link, self.happ_payload = generate_happ_turbo_link()
        self.happ_qr_svg = vps_ops.make_qr_svg(self.happ_link)

    def get_server_by_id(self, server_id: str) -> Tuple[Optional[ServerProfile], List[ServerProfile], str]:
        """Возвращает профиль сервера: при явно указанном неизвестном server_id НЕ подменяет на servers[0]."""
        servers, active_id = load_servers()
        req_id = (server_id or "").strip()
        target_id = req_id or active_id
        target = next((s for s in servers if s.id == target_id), None)
        if req_id:
            return target, servers, active_id
        if not target and servers:
            target = servers[0]
        return target, servers, active_id

    def build_tunnel_manager(self, srv: ServerProfile) -> TunnelManager:
        """Создаёт TunnelManager для указанного ServerProfile (учитывая автоподобранный локальный порт)."""
        eff_key = vps_ops._resolve_effective_ssh_key(srv)
        with self.lock:
            custom_local = self.tunnel_local_ports.get(srv.id)
        return TunnelManager(
            vps_ip=srv.vps_ip,
            panel_port=int(srv.panel_local_port),
            panel_path=srv.panel_path,
            ssh_port=int(srv.ssh_port),
            ssh_user=srv.ssh_user,
            ssh_key=eff_key or srv.ssh_key,
            local_port=custom_local,
        )

    def build_backups_payload(self, srv: Optional[ServerProfile]) -> List[Dict[str, Any]]:
        """Возвращает список бэкапов активного сервера со ссылками без токена в URL."""
        if not srv:
            return []
        items = vps_ops.list_server_backups(srv, self.backups_dir)
        for it in items:
            it["download_url"] = f"/api/backup/download?path={quote(it['rel_db_path'])}"
            if it.get("has_creds"):
                rel_creds = f"{it['folder']}/reality-forge-credentials.txt"
                it["creds_download_url"] = f"/api/backup/download?path={quote(rel_creds)}"
        return items

    def build_state_payload(self) -> Dict[str, Any]:
        """Собирает полное состояние веб-панели для GET /api/state."""
        servers, active_id = load_servers()
        active_srv = next((s for s in servers if s.id == active_id), servers[0] if servers else None)

        tunnel_active = False
        tunnel_owner_ip: Optional[str] = None
        tunnel_local_port: Optional[int] = None
        panel_url = ""
        if active_srv:
            tm = self.build_tunnel_manager(active_srv)
            tunnel_active = tm.is_tunnel_active()
            if tunnel_active:
                tunnel_owner_ip = tm.get_active_tunnel_target()
            tunnel_local_port = tm.local_port
            panel_url = tm.get_panel_url()

        with self.lock:
            cached_states = dict(self.server_cache)

        return {
            "ok": True,
            "version": __version__,
            "servers": [asdict(s) for s in servers],
            "active_id": active_id,
            "tunnel_active": tunnel_active,
            "tunnel_owner_ip": tunnel_owner_ip,
            "tunnel_local_port": tunnel_local_port,
            "panel_url": panel_url,
            "backups_dir": str(self.backups_dir),
            "backups": self.build_backups_payload(active_srv),
            "allowed_fingerprints": list(vps_ops.ALLOWED_FINGERPRINTS),
            "regions": {k: len(v) for k, v in REGIONAL_CANDIDATES.items()},
            "happ_link": self.happ_link,
            "happ_payload": self.happ_payload,
            "happ_qr_svg": self.happ_qr_svg,
            "cached_states": cached_states,
        }


def _make_handler(app: ControlCenterApp):
    """Создаёт класс HTTP-обработчика с привязкой к экземпляру ControlCenterApp."""

    class RadarHttpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, status: int, body: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                if content_type.startswith("text/html"):
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                        "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
                    )
                else:
                    self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
                if self.close_connection:
                    self.send_header("Connection", "close")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                pass

        def _send_json(self, payload: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, raw, "application/json; charset=utf-8")

        def _require_trusted_origin(self, check_origin_header: bool = False) -> bool:
            host_hdr = self.headers.get("Host", "")
            if not _is_trusted_host_header(host_hdr, app.port):
                self.close_connection = True
                self._send_json({"ok": False, "error": "Недопустимый заголовок Host."}, HTTPStatus.FORBIDDEN)
                return False
            if check_origin_header:
                origin_hdr = self.headers.get("Origin")
                if origin_hdr is not None and not _is_trusted_origin_header(origin_hdr, app.port):
                    self.close_connection = True
                    self._send_json({"ok": False, "error": "Запрос отклонён проверкой Origin."}, HTTPStatus.FORBIDDEN)
                    return False
                referer_hdr = self.headers.get("Referer")
                if origin_hdr is None and referer_hdr is not None and not _is_trusted_origin_header(referer_hdr, app.port):
                    self.close_connection = True
                    self._send_json({"ok": False, "error": "Запрос отклонён проверкой Referer."}, HTTPStatus.FORBIDDEN)
                    return False
            return True

        def _require_token(self) -> bool:
            """Проверяет заголовок X-Radar-Token (токены в URL query строго запрещены)."""
            token = self.headers.get("X-Radar-Token", "")
            if not token or not secrets.compare_digest(token, app.token):
                self.close_connection = True
                self._send_json({"ok": False, "error": "Неверный или отсутствующий токен сессии."}, HTTPStatus.FORBIDDEN)
                return False
            return True

        def _read_json_body(self) -> Dict[str, Any]:
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                raise _HttpInputError(HTTPStatus.LENGTH_REQUIRED, "Transfer-Encoding: chunked не поддерживается.", close_conn=True)

            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return {}
            try:
                length = int(raw_len.strip())
            except ValueError:
                raise _HttpInputError(HTTPStatus.BAD_REQUEST, "Некорректный заголовок Content-Length.", close_conn=True)

            if length < 0:
                raise _HttpInputError(HTTPStatus.BAD_REQUEST, "Отрицательный Content-Length.", close_conn=True)
            if length > MAX_JSON_BODY_BYTES:
                raise _HttpInputError(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    f"Размер тела запроса превышает {MAX_JSON_BODY_BYTES // (1024 * 1024)} МБ.",
                    close_conn=True,
                )
            if length == 0:
                return {}

            try:
                raw = self.rfile.read(length)
            except (socket.timeout, TimeoutError) as e:
                raise _HttpInputError(HTTPStatus.REQUEST_TIMEOUT, "Таймаут чтения тела HTTP-запроса.", close_conn=True) from e
            if len(raw) != length:
                raise _HttpInputError(HTTPStatus.BAD_REQUEST, "Неполное тело запроса.", close_conn=True)
            try:
                parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
            except Exception as e:
                raise _HttpInputError(HTTPStatus.BAD_REQUEST, f"Некорректный JSON: {e}", close_conn=False)
            if not isinstance(parsed, dict):
                raise _HttpInputError(HTTPStatus.BAD_REQUEST, "Ожидался JSON-объект.", close_conn=False)
            return parsed

        def _resolve_server(self, data: Dict[str, Any]) -> Optional[ServerProfile]:
            req_id = str(data.get("id") or "").strip()
            srv, servers, _ = app.get_server_by_id(req_id)
            if not servers:
                self._send_json({"ok": False, "error": "Сначала добавьте хотя бы один сервер VPS."}, HTTPStatus.BAD_REQUEST)
                return None
            if not srv:
                self._send_json({"ok": False, "error": f"Сервер '{req_id}' не найден."}, HTTPStatus.NOT_FOUND)
                return None
            return srv

        def do_GET(self) -> None:
            try:
                if not self._require_trusted_origin(check_origin_header=False):
                    return
                parsed = urlparse(self.path)
                path = parsed.path

                if path == "/" or path == "/index.html":
                    index_file = app.static_dir / "index.html"
                    if not index_file.exists():
                        self._send_json({"ok": False, "error": "Файл интерфейса index.html не найден."}, HTTPStatus.NOT_FOUND)
                        return
                    html = (
                        index_file.read_text(encoding="utf-8")
                        .replace("__RADAR_TOKEN__", app.token)
                        .replace("__APP_VERSION__", __version__)
                    )
                    self._send_bytes(HTTPStatus.OK, html.encode("utf-8"), "text/html; charset=utf-8")
                    return

                if path == "/api/ping":
                    self._send_json({"ok": True, "app": "reality-control-center", "version": __version__, "port": app.port})
                    return

                if path == "/api/state":
                    if not self._require_token():
                        return
                    self._send_json(app.build_state_payload())
                    return

                if path == "/api/qr/png":
                    if not self._require_token():
                        return
                    qs = parse_qs(parsed.query)
                    text = (qs.get("data") or [""])[0].strip()
                    if not text:
                        self._send_json({"ok": False, "error": "Нет текста для QR."}, HTTPStatus.BAD_REQUEST)
                        return
                    try:
                        png_bytes = vps_ops.make_qr_png_bytes(text)
                    except ValueError as e:
                        self._send_json({"ok": False, "error": str(e)}, HTTPStatus.BAD_REQUEST)
                        return
                    self._send_bytes(
                        HTTPStatus.OK,
                        png_bytes,
                        "image/png",
                        {"Content-Disposition": 'inline; filename="qr.png"'},
                    )
                    return

                if path == "/api/backup/download":
                    if not self._require_token():
                        return
                    qs = parse_qs(parsed.query)
                    rel = (qs.get("path") or [""])[0]
                    if not rel:
                        self._send_json({"ok": False, "error": "Не указан путь бэкапа."}, HTTPStatus.BAD_REQUEST)
                        return
                    try:
                        base_dir = app.backups_dir.resolve()
                        target_file = (base_dir / rel).resolve()
                        target_file.relative_to(base_dir)
                    except Exception:
                        self._send_json({"ok": False, "error": "Недопустимый путь к файлу бэкапа."}, HTTPStatus.FORBIDDEN)
                        return
                    if target_file.suffix.lower() not in (".db", ".txt"):
                        self._send_json({"ok": False, "error": "Недопустимый тип файла для скачивания."}, HTTPStatus.FORBIDDEN)
                        return
                    if not target_file.is_file():
                        self._send_json({"ok": False, "error": "Файл бэкапа не найден."}, HTTPStatus.NOT_FOUND)
                        return
                    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", target_file.name) or "x-ui.db"
                    data = target_file.read_bytes()
                    self._send_bytes(
                        HTTPStatus.OK,
                        data,
                        "application/octet-stream",
                        {"Content-Disposition": f'attachment; filename="{safe_name}"'},
                    )
                    return

                self._send_json({"ok": False, "error": "Маршрут не найден."}, HTTPStatus.NOT_FOUND)
            except ConfigCorruptError as e:
                self._send_json({"ok": False, "error": str(e), "corrupt_config": True}, HTTPStatus.INTERNAL_SERVER_ERROR)
            except Exception as e:
                self.close_connection = True
                self._send_json({"ok": False, "error": f"Внутренняя ошибка GET: {e}"}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_POST(self) -> None:
            if not self._require_trusted_origin(check_origin_header=True):
                return
            if not self._require_token():
                return

            parsed = urlparse(self.path)
            path = parsed.path

            try:
                data = self._read_json_body()
            except _HttpInputError as e:
                if e.close_conn:
                    self.close_connection = True
                self._send_json({"ok": False, "error": e.message}, e.status)
                return
            except Exception as e:
                self.close_connection = True
                self._send_json({"ok": False, "error": f"Некорректный запрос: {e}"}, HTTPStatus.BAD_REQUEST)
                return

            try:
                self._dispatch_post(path, data)
            except ConfigCorruptError as e:
                self._send_json({"ok": False, "error": str(e), "corrupt_config": True}, HTTPStatus.INTERNAL_SERVER_ERROR)
            except ValueError as e:
                self._send_json({"ok": False, "error": str(e)}, HTTPStatus.BAD_REQUEST)
            except Exception as e:
                self._send_json({"ok": False, "error": f"Внутренняя ошибка сервера: {e}"}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def _dispatch_post(self, path: str, data: Dict[str, Any]) -> None:
            routes = {
                "/api/servers": lambda: self._handle_save_server(data),
                "/api/servers/select": lambda: self._handle_select_server(data),
                "/api/servers/delete": lambda: self._handle_delete_server(data),
                "/api/servers/probe-all": self._handle_probe_all,
                "/api/servers/import": lambda: self._handle_import_server(data),
                "/api/servers/health": lambda: self._handle_health_server(data),
                "/api/servers/tunnel": lambda: self._handle_tunnel_server(data),
                "/api/servers/ssh-check": lambda: self._handle_ssh_check(data),
                "/api/servers/ssh-install": lambda: self._handle_ssh_install(data),
                "/api/servers/client-add": lambda: self._handle_client_add(data),
                "/api/servers/client-delete": lambda: self._handle_client_delete(data),
                "/api/servers/client-toggle": lambda: self._handle_client_toggle(data),
                "/api/servers/client-limits": lambda: self._handle_client_limits(data),
                "/api/servers/client-reset-traffic": lambda: self._handle_client_reset_traffic(data),
                "/api/servers/reality-settings": lambda: self._handle_reality_settings(data),
                "/api/servers/enable-sniffing": lambda: self._handle_enable_sniffing(data),
                "/api/servers/xui-restart": lambda: self._handle_xui_restart(data),
                "/api/servers/logs": lambda: self._handle_server_logs(data),
                "/api/servers/backups": lambda: self._handle_list_backups(data),
                "/api/servers/restore": lambda: self._handle_restore_backup(data),
                "/api/servers/ru-policy": lambda: self._handle_ru_policy(data),
                "/api/servers/switch-donor": lambda: self._handle_switch_donor(data),
                "/api/servers/backup": lambda: self._handle_backup(data),
                "/api/scan": lambda: self._handle_scan(data),
                "/api/qr": lambda: self._handle_qr(data),
                "/api/qr/png": lambda: self._handle_qr_png(data),
                "/api/happ/launch": self._handle_happ_launch,
                "/api/backups/open-folder": self._handle_open_backups_folder,
            }
            if path == "/api/shutdown":
                self._send_json({"ok": True, "message": "Веб-сервер панели остановлен."})
                if app.httpd:
                    threading.Thread(target=app.httpd.shutdown, daemon=True).start()
                return

            handler = routes.get(path)
            if handler:
                handler()
            else:
                self._send_json({"ok": False, "error": "Неизвестный API-метод."}, HTTPStatus.NOT_FOUND)

        def _handle_save_server(self, data: Dict[str, Any]) -> None:
            vps_ip = str(data.get("vps_ip") or "").strip()
            if not vps_ip:
                self._send_json({"ok": False, "error": "Укажите IP-адрес или домен VPS."}, HTTPStatus.BAD_REQUEST)
                return

            servers, _ = load_servers()
            existing_ids = {s.id for s in servers}
            req_id = str(data.get("id") or "").strip()
            old = next((s for s in servers if s.id == req_id), None) if req_id else None
            if req_id and old is None:
                self._send_json({"ok": False, "error": f"Сервер '{req_id}' для редактирования не найден."}, HTTPStatus.NOT_FOUND)
                return
            srv_id = req_id if req_id else _slugify_server_id(vps_ip, existing_ids)

            def _port_val(key: str, default: int) -> int:
                if key not in data or data.get(key) in (None, ""):
                    return default
                return validate_port(data.get(key), label=key)

            try:
                set_active_flag = _parse_strict_bool(data.get("set_active"), default=True, field_name="set_active")
                raw_name = "" if data.get("name") is None else str(data.get("name")).strip()
                resolved_name = raw_name or (old.name if old else "") or vps_ip

                if "panel_path" in data and data.get("panel_path") is not None:
                    resolved_panel_path = normalize_panel_path(str(data.get("panel_path")))
                else:
                    resolved_panel_path = old.panel_path if old else DEFAULT_PANEL_PATH

                if "panel_username" in data:
                    raw_pu = data.get("panel_username")
                    resolved_panel_username = "" if raw_pu is None else str(raw_pu).strip()
                else:
                    resolved_panel_username = old.panel_username if old else ""

                if "panel_password" in data:
                    raw_pp = data.get("panel_password")
                    resolved_panel_password = "" if raw_pp is None else str(raw_pp).strip()
                else:
                    resolved_panel_password = old.panel_password if old else ""

                raw_ssh_user = data.get("ssh_user")
                resolved_ssh_user = ("" if raw_ssh_user is None else str(raw_ssh_user).strip()) or (old.ssh_user if old else "root")
                raw_donor = data.get("active_donor")
                resolved_donor = ("" if raw_donor is None else str(raw_donor).strip()) or (old.active_donor if old else DEFAULT_ACTIVE_DONOR)
                raw_ru = data.get("ru_policy")
                resolved_ru = ("" if raw_ru is None else str(raw_ru).strip()) or (old.ru_policy if old else "unknown")

                profile = ServerProfile(
                    id=srv_id,
                    name=resolved_name,
                    vps_ip=vps_ip,
                    vps_port=_port_val("vps_port", old.vps_port if old else DEFAULT_VPS_PORT),
                    ssh_port=_port_val("ssh_port", old.ssh_port if old else DEFAULT_SSH_PORT),
                    ssh_user=resolved_ssh_user,
                    ssh_key=(str(data.get("ssh_key")).strip() if data.get("ssh_key") is not None else (old.ssh_key if old else None)) or None,
                    panel_local_port=_port_val("panel_local_port", old.panel_local_port if old else DEFAULT_PANEL_LOCAL_PORT),
                    panel_path=resolved_panel_path,
                    panel_username=resolved_panel_username,
                    panel_password=resolved_panel_password,
                    active_donor=resolved_donor,
                    ru_policy=resolved_ru,
                )
            except ValueError as e:
                self._send_json({"ok": False, "error": str(e)}, HTTPStatus.BAD_REQUEST)
                return

            if old and (old.vps_ip != profile.vps_ip or old.ssh_port != profile.ssh_port or old.ssh_user != profile.ssh_user or old.vps_port != profile.vps_port or old.panel_local_port != profile.panel_local_port):
                with app.lock:
                    app.server_cache.pop(srv_id, None)
                    app.tunnel_local_ports.pop(srv_id, None)

            servers, active_id = upsert_server(profile, set_active=set_active_flag)
            self._send_json({
                "ok": True,
                "server": asdict(profile),
                "servers": [asdict(s) for s in servers],
                "active_id": active_id,
            })

        def _handle_select_server(self, data: Dict[str, Any]) -> None:
            target_id = str(data.get("id") or "").strip()
            if not target_id:
                self._send_json({"ok": False, "error": "Не указан ID сервера."}, HTTPStatus.BAD_REQUEST)
                return
            found, _, _ = select_active_server(target_id)
            if not found:
                self._send_json({"ok": False, "error": "Выбранный сервер не найден."}, HTTPStatus.NOT_FOUND)
                return
            state = app.build_state_payload()
            state["selected_id"] = target_id
            self._send_json(state)

        def _handle_delete_server(self, data: Dict[str, Any]) -> None:
            target_id = str(data.get("id") or "").strip()
            if not target_id:
                self._send_json({"ok": False, "error": "Не указан ID сервера."}, HTTPStatus.BAD_REQUEST)
                return
            servers_before, _ = load_servers()
            if not any(s.id == target_id for s in servers_before):
                self._send_json({"ok": False, "error": f"Сервер '{target_id}' не найден."}, HTTPStatus.NOT_FOUND)
                return
            servers, active_id = delete_server(target_id)
            with app.lock:
                app.server_cache.pop(target_id, None)
                app.tunnel_local_ports.pop(target_id, None)
            self._send_json({
                "ok": True,
                "servers": [asdict(s) for s in servers],
                "active_id": active_id,
            })

        def _handle_probe_all(self) -> None:
            servers, _ = load_servers()
            probes = vps_ops.probe_servers_tcp(servers, timeout=2.0)
            self._send_json({"ok": True, "probes": probes})

        def _handle_import_server(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            res = vps_ops.import_server_state(srv)
            if res.get("ok"):
                # Проверяем, не был ли сервер удалён или переконфигурирован (IP/порты/ssh_user) во время импорта
                latest_servers, _ = load_servers()
                if any(
                    s.id == srv.id
                    and s.vps_ip == srv.vps_ip
                    and int(s.vps_port) == int(srv.vps_port)
                    and int(s.ssh_port) == int(srv.ssh_port)
                    and s.ssh_user == srv.ssh_user
                    for s in latest_servers
                ):
                    with app.lock:
                        app.server_cache[srv.id] = res.get("data") or {}
            self._send_json(res)

        def _handle_health_server(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            with app.lock:
                local_panel_port = app.tunnel_local_ports.get(srv.id, int(srv.panel_local_port))
            sentinel = VpsSentinel(
                vps_ip=srv.vps_ip,
                vpn_port=int(srv.vps_port),
                ssh_port=int(srv.ssh_port),
                panel_port=local_panel_port,
                panel_path=srv.panel_path,
                active_donor=srv.active_donor,
                timeout=3.5,
            )
            report = sentinel.run_full_diagnostic()
            self._send_json({"ok": True, "report": asdict(report)})

        def _handle_tunnel_server(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            action = str(data.get("action") or "status").strip().lower()
            tm = app.build_tunnel_manager(srv)
            panel_url = tm.get_panel_url()

            if action == "status":
                state, owner_ip = tm._inspect_port_owner()
                active = state != "free"
                self._send_json({
                    "ok": True,
                    "active": active,
                    "owner_ip": owner_ip,
                    "busy_foreign": state == "foreign",
                    "local_port": tm.local_port,
                    "panel_url": panel_url,
                    "message": "Порт занят сторонним процессом." if state == "foreign" else ("Туннель активен." if active else "Туннель остановлен."),
                })
                return

            if action in ("start", "open"):
                open_os_browser = _parse_strict_bool(data.get("open_os_browser"), default=False, field_name="open_os_browser")
                switch_existing = _parse_strict_bool(data.get("switch_existing"), default=False, field_name="switch_existing")
                ok, msg = tm.start_tunnel(open_browser=open_os_browser, switch_if_other=switch_existing)
                needs_password = msg.startswith("NEEDS_PASSWORD|")
                busy_other = msg.startswith("BUSY_OTHER|")
                busy_foreign = msg.startswith("BUSY_FOREIGN|")
                with app.lock:
                    if ok or needs_password:
                        app.tunnel_local_ports[srv.id] = tm.local_port
                panel_url = tm.get_panel_url()
                other_owner = None
                if needs_password or busy_foreign:
                    clean_msg = msg.split("|", 1)[1]
                elif busy_other:
                    parts = msg.split("|", 2)
                    other_owner = parts[1] if len(parts) > 1 else ""
                    clean_msg = parts[2] if len(parts) > 2 else msg
                else:
                    clean_msg = msg

                active_now = tm.is_tunnel_active()
                owner_now = tm.get_active_tunnel_target() if active_now else None
                self._send_json({
                    "ok": ok,
                    "active": active_now,
                    "owner_ip": owner_now or other_owner,
                    "busy_other": busy_other,
                    "busy_foreign": busy_foreign,
                    "needs_password": needs_password,
                    "local_port": tm.local_port,
                    "panel_url": panel_url,
                    "message": clean_msg,
                })
                return

            if action == "stop":
                ok, msg = tm.stop_tunnel()
                active_now = tm.is_tunnel_active()
                owner_now = tm.get_active_tunnel_target() if active_now else None
                if ok:
                    with app.lock:
                        app.tunnel_local_ports.pop(srv.id, None)
                    tm.local_port = int(srv.panel_local_port)
                self._send_json({
                    "ok": ok,
                    "active": active_now,
                    "owner_ip": owner_now,
                    "local_port": tm.local_port,
                    "panel_url": tm.get_panel_url(),
                    "message": msg,
                })
                return

            self._send_json({"ok": False, "error": f"Неизвестное действие туннеля: {action}"}, HTTPStatus.BAD_REQUEST)

        def _handle_ssh_check(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            raw_install_key = data.get("install_key")
            if raw_install_key is not None and not isinstance(raw_install_key, str):
                self._send_json({"ok": False, "error": "Параметр install_key должен быть строкой."}, HTTPStatus.BAD_REQUEST)
                return
            clean_install_key = raw_install_key.strip() if isinstance(raw_install_key, str) and raw_install_key.strip() else None
            self._send_json(vps_ops.check_ssh_key_auth(srv, install_key=clean_install_key))

        def _handle_ssh_install(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            self._send_json(vps_ops.launch_ssh_key_install(srv))

        def _handle_client_add(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            raw_name = str(data.get("email") or data.get("name") or "").strip()
            res = vps_ops.add_client_on_server(srv, raw_name)
            err_status = _client_op_error_status(res)
            if err_status is not None:
                self._send_json(res, err_status)
                return
            if res.get("ok"):
                with app.lock:
                    cached = app.server_cache.get(srv.id)
                    if cached and isinstance(cached.get("clients"), list):
                        cached["clients"].append({
                            "id": res["uuid"],
                            "email": res["email"],
                            "subId": res.get("subId", ""),
                            "flow": res.get("flow", "xtls-rprx-vision"),
                            "enable": True,
                            "up": 0,
                            "down": 0,
                            "limitIp": 0,
                            "totalGB": 0,
                            "expiryTime": 0,
                            "vless": res.get("vless", ""),
                        })
            self._send_json(res)

        def _handle_client_delete(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            email = str(data.get("email") or data.get("client_id") or "").strip()
            if not email:
                self._send_json({"ok": False, "error": "Не указано имя или UUID клиента."}, HTTPStatus.BAD_REQUEST)
                return
            res = vps_ops.remove_client_on_server(srv, email)
            err_status = _client_op_error_status(res)
            if err_status is not None:
                self._send_json(res, err_status)
                return
            if res.get("ok"):
                with app.lock:
                    cached = app.server_cache.get(srv.id)
                    if cached and isinstance(cached.get("clients"), list):
                        cached["clients"] = [c for c in cached["clients"] if c.get("email") != email and c.get("id") != email]
            self._send_json(res)

        def _handle_client_toggle(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            email = str(data.get("email") or data.get("client_id") or "").strip()
            if not email:
                self._send_json({"ok": False, "error": "Не указано имя или UUID клиента."}, HTTPStatus.BAD_REQUEST)
                return
            enable = _parse_strict_bool(data.get("enable"), default=True, field_name="enable")
            res = vps_ops.toggle_client_on_server(srv, email, enable)
            err_status = _client_op_error_status(res)
            if err_status is not None:
                self._send_json(res, err_status)
                return
            if res.get("ok"):
                with app.lock:
                    cached = app.server_cache.get(srv.id)
                    if cached and isinstance(cached.get("clients"), list):
                        for c in cached["clients"]:
                            if c.get("email") == email or c.get("id") == email:
                                c["enable"] = enable
            self._send_json(res)

        def _handle_client_limits(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            email = str(data.get("email") or data.get("client_id") or "").strip()
            if not email:
                self._send_json({"ok": False, "error": "Не указано имя или UUID клиента."}, HTTPStatus.BAD_REQUEST)
                return
            try:
                raw_gb = data.get("total_gb", 0)
                raw_days = data.get("days_valid", 0)
                raw_ip = data.get("limit_ip", 0)
                if any(isinstance(x, bool) for x in (raw_gb, raw_days, raw_ip)):
                    raise ValueError("bool")
                if any(isinstance(x, float) and not x.is_integer() for x in (raw_days, raw_ip)):
                    raise ValueError("non_int")
                total_gb = float(0 if raw_gb in (None, "") else raw_gb)
                days_valid = int(0 if raw_days in (None, "") else raw_days)
                limit_ip = int(0 if raw_ip in (None, "") else raw_ip)
                if (
                    not math.isfinite(total_gb)
                    or total_gb < 0
                    or total_gb > 1048576
                    or days_valid < 0
                    or days_valid > 36500
                    or limit_ip < 0
                    or limit_ip > 10000
                ):
                    raise ValueError("range")
                after_first = _parse_strict_bool(data.get("after_first"), default=False, field_name="after_first")
            except (TypeError, ValueError, OverflowError):
                self._send_json(
                    {
                        "ok": False,
                        "error": "Лимиты должны быть в допустимых пределах (GB: 0..1048576, дней: целое 0..36500, IP: целое 0..10000).",
                    },
                    HTTPStatus.BAD_REQUEST,
                )
                return

            res = vps_ops.update_client_limits_on_server(
                srv, email, total_gb, days_valid, limit_ip, after_first=after_first
            )
            err_status = _client_op_error_status(res)
            if err_status is not None:
                self._send_json(res, err_status)
                return
            if res.get("ok"):
                with app.lock:
                    cached = app.server_cache.get(srv.id)
                    if cached and isinstance(cached.get("clients"), list):
                        for c in cached["clients"]:
                            if c.get("email") == email or c.get("id") == email:
                                c["totalGB"] = res.get("totalGB", 0)
                                c["expiryTime"] = res.get("expiryTime", 0)
                                c["limitIp"] = res.get("limitIp", 0)
            self._send_json(res)

        def _handle_client_reset_traffic(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            email = str(data.get("email") or data.get("client_id") or "").strip()
            if not email:
                self._send_json({"ok": False, "error": "Не указано имя или UUID клиента."}, HTTPStatus.BAD_REQUEST)
                return
            res = vps_ops.reset_client_traffic_on_server(srv, email)
            err_status = _client_op_error_status(res)
            if err_status is not None:
                self._send_json(res, err_status)
                return
            if res.get("ok"):
                with app.lock:
                    cached = app.server_cache.get(srv.id)
                    if cached and isinstance(cached.get("clients"), list):
                        for c in cached["clients"]:
                            if c.get("email") == email or c.get("id") == email:
                                c["up"] = 0
                                c["down"] = 0
            self._send_json(res)

        def _handle_reality_settings(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            fp = data.get("fingerprint")
            if fp is not None and not isinstance(fp, str):
                self._send_json({"ok": False, "error": "Параметр fingerprint должен быть строкой."}, HTTPStatus.BAD_REQUEST)
                return
            regen = _parse_strict_bool(data.get("regenerate_sid"), default=False, field_name="regenerate_sid")
            res = vps_ops.update_reality_settings_on_server(srv, fingerprint=fp, regenerate_sid=regen)
            if not res.get("ok") and any(m in str(res.get("error", "")) for m in ("Недопустимый fingerprint", "Не указаны изменения", "должен быть строкой")):
                self._send_json(res, HTTPStatus.BAD_REQUEST)
                return
            if res.get("ok"):
                with app.lock:
                    cached = app.server_cache.get(srv.id)
                    if cached and isinstance(cached.get("inbound"), dict):
                        inb = cached["inbound"]
                        inb["fp"] = res["fp"]
                        inb["sid"] = res["sid"]
                        if isinstance(cached.get("clients"), list):
                            for cl in cached["clients"]:
                                if isinstance(cl, dict) and cl.get("id"):
                                    cl["vless"] = vps_ops._build_vless_uri(
                                        uid=str(cl.get("id") or ""),
                                        host_ip=srv.vps_ip,
                                        port=int(inb.get("port") or srv.vps_port),
                                        pbk=str(inb.get("pbk") or ""),
                                        fp=str(inb.get("fp") or "chrome"),
                                        sni=str(inb.get("sni") or srv.active_donor),
                                        sid=str(inb.get("sid") or ""),
                                        flow=str(cl.get("flow") or "xtls-rprx-vision"),
                                        remark=str(inb.get("remark") or "Reality"),
                                        email=str(cl.get("email") or cl.get("id") or "client"),
                                    )
            self._send_json(res)

        def _handle_enable_sniffing(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            res = vps_ops.enable_inbound_sniffing_on_server(srv)
            if res.get("ok"):
                with app.lock:
                    if srv.id in app.server_cache:
                        app.server_cache[srv.id]["sniffing"] = res["sniffing"]
            self._send_json(res)

        def _handle_xui_restart(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            self._send_json(vps_ops.restart_xui_on_server(srv))

        def _handle_server_logs(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            raw_lines = data.get("lines", 80)
            if isinstance(raw_lines, bool) or (isinstance(raw_lines, float) and not raw_lines.is_integer()):
                self._send_json({"ok": False, "error": "Некорректное количество строк логов."}, HTTPStatus.BAD_REQUEST)
                return
            try:
                if isinstance(raw_lines, float) and not math.isfinite(raw_lines):
                    raise ValueError
                lines = int(80 if raw_lines in (None, "") else raw_lines)
                if lines < 1 or lines > 5000:
                    raise ValueError
            except (TypeError, ValueError, OverflowError):
                self._send_json({"ok": False, "error": "Некорректное количество строк логов (допустимо 1..5000)."}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json(vps_ops.fetch_server_logs(srv, lines=lines))

        def _handle_list_backups(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            self._send_json({"ok": True, "backups": app.build_backups_payload(srv)})

        def _handle_restore_backup(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            folder = str(data.get("folder") or "").strip()
            res = vps_ops.restore_server_db(srv, folder, app.backups_dir)
            if not res.get("ok"):
                raw_status = res.pop("status_code", None)
                if raw_status in (400, 403, 404):
                    self._send_json(res, int(raw_status))
                    return
                err = str(res.get("error", ""))
                if "Недопустим" in err or "Не указана папка" in err:
                    self._send_json(res, HTTPStatus.BAD_REQUEST)
                    return
                if "принадлежит другому серверу" in err:
                    self._send_json(res, HTTPStatus.FORBIDDEN)
                    return
                if "не найден" in err:
                    self._send_json(res, HTTPStatus.NOT_FOUND)
                    return
            else:
                with app.lock:
                    app.server_cache.pop(srv.id, None)
            self._send_json(res)

        def _handle_ru_policy(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            block_ru = _parse_strict_bool(data.get("block_ru"), default=True, field_name="block_ru")
            res = vps_ops.set_ru_policy_on_server(srv, block_ru)
            if res.get("ok"):
                with app.lock:
                    if srv.id in app.server_cache:
                        app.server_cache[srv.id]["ru_policy"] = res["ru_policy"]
                        if "domain_strategy" in res:
                            app.server_cache[srv.id]["domain_strategy"] = res["domain_strategy"]
            self._send_json(res)

        def _handle_switch_donor(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            new_donor = str(data.get("domain") or "").strip()
            if not new_donor:
                self._send_json({"ok": False, "error": "Укажите корректный домен SNI."}, HTTPStatus.BAD_REQUEST)
                return
            force = _parse_strict_bool(data.get("force"), default=False, field_name="force")
            res = vps_ops.switch_donor_for_server(srv, new_donor, force=force)
            if res.get("ok"):
                with app.lock:
                    cached = app.server_cache.get(srv.id)
                    if cached and isinstance(cached.get("inbound"), dict):
                        inb = cached["inbound"]
                        inb["sni"] = res["sni"]
                        if isinstance(cached.get("clients"), list):
                            for cl in cached["clients"]:
                                if isinstance(cl, dict) and cl.get("id"):
                                    cl["vless"] = vps_ops._build_vless_uri(
                                        uid=str(cl.get("id") or ""),
                                        host_ip=srv.vps_ip,
                                        port=int(inb.get("port") or srv.vps_port),
                                        pbk=str(inb.get("pbk") or ""),
                                        fp=str(inb.get("fp") or "chrome"),
                                        sni=str(inb.get("sni") or res["sni"]),
                                        sid=str(inb.get("sid") or ""),
                                        flow=str(cl.get("flow") or "xtls-rprx-vision"),
                                        remark=str(inb.get("remark") or "Reality"),
                                        email=str(cl.get("email") or cl.get("id") or "client"),
                                    )
            self._send_json(res)

        def _handle_backup(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            res = vps_ops.backup_server_db(srv, app.backups_dir)
            if res.get("ok"):
                try:
                    rel_db = (Path(res["path"]) / "x-ui.db").resolve().relative_to(app.backups_dir.resolve())
                    res["download_url"] = f"/api/backup/download?path={quote(rel_db.as_posix())}"
                except Exception:
                    pass
            self._send_json(res)

        def _handle_scan(self, data: Dict[str, Any]) -> None:
            raw_input = data.get("domains") if "domains" in data else data.get("domain")
            custom_raw = ("" if raw_input is None else str(raw_input)).strip()
            invalid_domains: List[str] = []
            if custom_raw:
                domains: List[str] = []
                for token in re.split(r"[\s,;]+", custom_raw):
                    clean_tok = token.strip()
                    if not clean_tok:
                        continue
                    try:
                        domains.append(validate_active_donor(clean_tok, default=""))
                    except ValueError:
                        invalid_domains.append(clean_tok)
                        continue
                domains = list(dict.fromkeys(domains))[:50]
                if not domains:
                    self._send_json(
                        {"ok": False, "error": "Указанные домены имеют некорректный формат (ожидается домен вида example.com).", "invalid_domains": invalid_domains},
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
            else:
                region = str(data.get("region") or "nl").strip().lower()
                domains = list(dict.fromkeys(get_candidates_by_region(region)))[:50]
                if not domains:
                    self._send_json({"ok": False, "error": "Список доменов для сканирования пуст."}, HTTPStatus.BAD_REQUEST)
                    return

            scanner = RealityScanner(timeout=3.5, max_workers=12)
            results = scanner.scan_domain_list(domains)
            payload_out: Dict[str, Any] = {
                "ok": True,
                "count": len(results),
                "results": [asdict(r) for r in results],
            }
            if invalid_domains:
                payload_out["invalid_domains"] = list(dict.fromkeys(invalid_domains))[:20]
            self._send_json(payload_out)

        def _handle_qr(self, data: Dict[str, Any]) -> None:
            text = str(data.get("data") or "").strip()
            if not text:
                self._send_json({"ok": False, "error": "Нет текста для генерации QR-кода."}, HTTPStatus.BAD_REQUEST)
                return
            try:
                svg = vps_ops.make_qr_svg(text)
            except ValueError as e:
                self._send_json({"ok": False, "error": str(e)}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json({"ok": True, "svg": svg})

        def _handle_qr_png(self, data: Dict[str, Any]) -> None:
            text = str(data.get("data") or "").strip()
            if not text:
                self._send_json({"ok": False, "error": "Нет текста для PNG QR-кода."}, HTTPStatus.BAD_REQUEST)
                return
            try:
                png = vps_ops.make_qr_png_bytes(text)
            except ValueError as e:
                self._send_json({"ok": False, "error": str(e)}, HTTPStatus.BAD_REQUEST)
                return
            self._send_bytes(HTTPStatus.OK, png, "image/png")

        def _handle_happ_launch(self) -> None:
            try:
                _open_uri_os(app.happ_link)
                self._send_json({"ok": True, "message": "Пресет отправлен в приложение Happ."})
            except Exception as e:
                self._send_json({"ok": False, "error": f"Не удалось открыть Happ на ПК: {e}"})

        def _handle_open_backups_folder(self) -> None:
            app.backups_dir.mkdir(parents=True, exist_ok=True)
            try:
                _open_uri_os(str(app.backups_dir))
                self._send_json({"ok": True, "path": str(app.backups_dir)})
            except Exception as e:
                self._send_json({"ok": False, "error": f"Не удалось открыть папку бэкапов: {e}"})

    return RadarHttpHandler


def create_server(repo_root: Path, port: int = 0) -> ControlCenterApp:
    """Создаёт и биндит локальный веб-сервер Reality Control Center на 127.0.0.1."""
    app = ControlCenterApp(repo_root=repo_root)
    bind_port = port if port > 0 else _find_free_port(18765)

    class _ReusableServer(ThreadingHTTPServer):
        allow_reuse_address = (os.name != "nt")
        daemon_threads = True

        def server_bind(self) -> None:
            if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            super().server_bind()

    httpd = _ReusableServer(("127.0.0.1", bind_port), _make_handler(app))
    app.httpd = httpd
    app.port = int(httpd.server_address[1])
    return app
