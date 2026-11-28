"""
Локальный веб-сервер (127.0.0.1) для панели управления Reality Control Center.
Обеспечивает REST API поверх модулей control_center/* с защитой сессионным X-Radar-Token.
"""

from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from control_center.config import (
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
    save_servers,
    upsert_server,
)
from control_center.routing import generate_happ_turbo_link
from control_center.scanner import RealityScanner
from control_center.sentinel import VpsSentinel
from control_center.tunnel import TunnelManager
from control_center import vps_ops


def _find_free_port(preferred: int = 18765) -> int:
    """Подбирает свободный локальный TCP-порт на 127.0.0.1."""
    for candidate in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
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


def _open_uri_os(uri: str) -> None:
    """Открывает URI/ссылку (например, happ://) средствами ОС."""
    if sys.platform == "win32":
        os.startfile(uri)  # type: ignore[attr-defined]
    else:
        opener = "open" if sys.platform == "darwin" else "xdg-open"
        subprocess.Popen([opener, uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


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

    def get_server_by_id(self, server_id: str) -> Tuple[Optional[ServerProfile], List[ServerProfile], str]:
        """Возвращает профиль сервера (по id или активный), весь список и active_id."""
        servers, active_id = load_servers()
        target_id = server_id or active_id
        target = next((s for s in servers if s.id == target_id), None)
        if not target and servers:
            target = servers[0]
        return target, servers, active_id

    def build_tunnel_manager(self, srv: ServerProfile) -> TunnelManager:
        """Создаёт TunnelManager для указанного ServerProfile."""
        eff_key = vps_ops._resolve_effective_ssh_key(srv)
        return TunnelManager(
            vps_ip=srv.vps_ip,
            panel_port=int(srv.panel_local_port),
            panel_path=srv.panel_path,
            ssh_port=int(srv.ssh_port),
            ssh_user=srv.ssh_user,
            ssh_key=eff_key or srv.ssh_key,
        )

    def build_backups_payload(self, srv: Optional[ServerProfile]) -> List[Dict[str, Any]]:
        """Возвращает список бэкапов активного сервера со ссылками на скачивание."""
        if not srv:
            return []
        items = vps_ops.list_server_backups(srv, self.backups_dir)
        for it in items:
            it["download_url"] = f"/api/backup/download?token={self.token}&path={it['rel_db_path']}"
        return items

    def build_state_payload(self) -> Dict[str, Any]:
        """Собирает полное состояние веб-панели для GET /api/state."""
        servers, active_id = load_servers()
        active_srv = next((s for s in servers if s.id == active_id), servers[0] if servers else None)

        tunnel_active = False
        tunnel_owner_ip: Optional[str] = None
        panel_url = ""
        if active_srv:
            tm = self.build_tunnel_manager(active_srv)
            tunnel_active = tm.is_tunnel_active()
            if tunnel_active:
                tunnel_owner_ip = tm.get_active_tunnel_target()
            panel_url = tm.get_panel_url()

        happ_link, happ_payload = generate_happ_turbo_link()
        happ_qr_svg = vps_ops.make_qr_svg(happ_link)

        with self.lock:
            cached_states = dict(self.server_cache)

        return {
            "ok": True,
            "servers": [asdict(s) for s in servers],
            "active_id": active_id,
            "tunnel_active": tunnel_active,
            "tunnel_owner_ip": tunnel_owner_ip,
            "panel_url": panel_url,
            "backups_dir": str(self.backups_dir),
            "backups": self.build_backups_payload(active_srv),
            "allowed_fingerprints": list(vps_ops.ALLOWED_FINGERPRINTS),
            "regions": {k: len(v) for k, v in REGIONAL_CANDIDATES.items()},
            "happ_link": happ_link,
            "happ_payload": happ_payload,
            "happ_qr_svg": happ_qr_svg,
            "cached_states": cached_states,
        }


def _make_handler(app: ControlCenterApp):
    """Создаёт класс HTTP-обработчика с привязкой к экземпляру ControlCenterApp."""

    class RadarHttpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, status: int, body: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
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

        def _require_token(self, query_token: Optional[str] = None) -> bool:
            header_token = self.headers.get("X-Radar-Token", "")
            token = header_token or (query_token or "")
            if not token or not secrets.compare_digest(token, app.token):
                self._send_json({"ok": False, "error": "Неверный или отсутствующий токен сессии."}, HTTPStatus.FORBIDDEN)
                return False
            return True

        def _read_json_body(self) -> Dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                return {}
            if length <= 0 or length > 2 * 1024 * 1024:
                return {}
            raw = self.rfile.read(length)
            if not raw:
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {}

        def _resolve_server(self, data: Dict[str, Any]) -> Optional[ServerProfile]:
            srv, _, _ = app.get_server_by_id(str(data.get("id") or ""))
            if not srv:
                self._send_json({"ok": False, "error": "Сначала добавьте хотя бы один сервер VPS."}, HTTPStatus.BAD_REQUEST)
                return None
            return srv

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                index_file = app.static_dir / "index.html"
                if not index_file.exists():
                    self._send_json({"ok": False, "error": "Файл интерфейса index.html не найден."}, HTTPStatus.NOT_FOUND)
                    return
                html = index_file.read_text(encoding="utf-8").replace("__RADAR_TOKEN__", app.token)
                self._send_bytes(HTTPStatus.OK, html.encode("utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/ping":
                self._send_json({"ok": True, "app": "reality-control-center", "port": app.port})
                return

            if path == "/api/state":
                if not self._require_token():
                    return
                self._send_json(app.build_state_payload())
                return

            if path == "/api/qr/png":
                qs = parse_qs(parsed.query)
                token = (qs.get("token") or [""])[0]
                if not self._require_token(token):
                    return
                text = (qs.get("data") or [""])[0].strip()
                if not text:
                    self._send_json({"ok": False, "error": "Нет текста для QR."}, HTTPStatus.BAD_REQUEST)
                    return
                png_bytes = vps_ops.make_qr_png_bytes(text)
                self._send_bytes(
                    HTTPStatus.OK,
                    png_bytes,
                    "image/png",
                    {"Content-Disposition": 'inline; filename="qr.png"'},
                )
                return

            if path == "/api/backup/download":
                qs = parse_qs(parsed.query)
                token = (qs.get("token") or [""])[0]
                if not self._require_token(token):
                    return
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

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            if not self._require_token():
                return

            try:
                data = self._read_json_body()
            except Exception as e:
                self._send_json({"ok": False, "error": f"Некорректный JSON: {e}"}, HTTPStatus.BAD_REQUEST)
                return

            try:
                self._dispatch_post(path, data)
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
            srv_id = req_id if req_id else _slugify_server_id(vps_ip, existing_ids)

            def _int_val(key: str, default: int) -> int:
                try:
                    return int(data.get(key, default) or default)
                except (TypeError, ValueError):
                    return default

            profile = ServerProfile(
                id=srv_id,
                name=str(data.get("name") or (old.name if old else "") or vps_ip).strip(),
                vps_ip=vps_ip,
                vps_port=_int_val("vps_port", old.vps_port if old else DEFAULT_VPS_PORT),
                ssh_port=_int_val("ssh_port", old.ssh_port if old else DEFAULT_SSH_PORT),
                ssh_user=str(data.get("ssh_user") or (old.ssh_user if old else "root")).strip() or "root",
                ssh_key=(str(data.get("ssh_key")).strip() if data.get("ssh_key") is not None else (old.ssh_key if old else None)) or None,
                panel_local_port=_int_val("panel_local_port", old.panel_local_port if old else DEFAULT_PANEL_LOCAL_PORT),
                panel_path=normalize_panel_path(str(data.get("panel_path") if "panel_path" in data else (old.panel_path if old else DEFAULT_PANEL_PATH))),
                panel_username=str(data.get("panel_username") if "panel_username" in data else (old.panel_username if old else "")).strip(),
                panel_password=str(data.get("panel_password") if "panel_password" in data else (old.panel_password if old else "")).strip(),
                active_donor=str(data.get("active_donor") or (old.active_donor if old else DEFAULT_ACTIVE_DONOR)).strip() or DEFAULT_ACTIVE_DONOR,
                ru_policy=str(data.get("ru_policy") or (old.ru_policy if old else "unknown")).strip() or "unknown",
            )
            if old and (old.vps_ip != profile.vps_ip or old.ssh_port != profile.ssh_port or old.ssh_user != profile.ssh_user or old.vps_port != profile.vps_port):
                with app.lock:
                    app.server_cache.pop(srv_id, None)

            servers, active_id = upsert_server(profile, set_active=bool(data.get("set_active", True)))
            self._send_json({
                "ok": True,
                "server": asdict(profile),
                "servers": [asdict(s) for s in servers],
                "active_id": active_id,
            })

        def _handle_select_server(self, data: Dict[str, Any]) -> None:
            target_id = str(data.get("id") or "").strip()
            servers, _ = load_servers()
            if not any(s.id == target_id for s in servers):
                self._send_json({"ok": False, "error": "Выбранный сервер не найден."}, HTTPStatus.NOT_FOUND)
                return
            save_servers(servers, target_id)
            state = app.build_state_payload()
            state["selected_id"] = target_id
            self._send_json(state)

        def _handle_delete_server(self, data: Dict[str, Any]) -> None:
            target_id = str(data.get("id") or "").strip()
            servers, active_id = delete_server(target_id)
            with app.lock:
                app.server_cache.pop(target_id, None)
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
                with app.lock:
                    app.server_cache[srv.id] = res.get("data") or {}
            self._send_json(res)

        def _handle_health_server(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            sentinel = VpsSentinel(
                vps_ip=srv.vps_ip,
                vpn_port=int(srv.vps_port),
                ssh_port=int(srv.ssh_port),
                panel_port=int(srv.panel_local_port),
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
                active = tm.is_tunnel_active()
                owner_ip = tm.get_active_tunnel_target() if active else None
                self._send_json({
                    "ok": True,
                    "active": active,
                    "owner_ip": owner_ip,
                    "panel_url": panel_url,
                    "message": "Туннель активен." if active else "Туннель остановлен.",
                })
                return

            if action in ("start", "open"):
                open_os_browser = bool(data.get("open_os_browser", False))
                switch_existing = bool(data.get("switch_existing", False))
                ok, msg = tm.start_tunnel(open_browser=open_os_browser, switch_if_other=switch_existing)
                needs_password = msg.startswith("NEEDS_PASSWORD|")
                busy_other = msg.startswith("BUSY_OTHER|")
                other_owner = None
                if needs_password:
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
                    "needs_password": needs_password,
                    "panel_url": panel_url,
                    "message": clean_msg,
                })
                return

            if action == "stop":
                ok, msg = tm.stop_tunnel()
                active_now = tm.is_tunnel_active()
                self._send_json({
                    "ok": ok,
                    "active": active_now,
                    "owner_ip": tm.get_active_tunnel_target() if active_now else None,
                    "panel_url": panel_url,
                    "message": msg,
                })
                return

            self._send_json({"ok": False, "error": f"Неизвестное действие туннеля: {action}"}, HTTPStatus.BAD_REQUEST)

        def _handle_ssh_check(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            self._send_json(vps_ops.check_ssh_key_auth(srv))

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
            self._send_json(vps_ops.add_client_on_server(srv, raw_name))

        def _handle_client_delete(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            email = str(data.get("email") or "").strip()
            self._send_json(vps_ops.remove_client_on_server(srv, email))

        def _handle_client_toggle(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            email = str(data.get("email") or "").strip()
            enable = bool(data.get("enable", True))
            self._send_json(vps_ops.toggle_client_on_server(srv, email, enable))

        def _handle_client_limits(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            email = str(data.get("email") or "").strip()
            try:
                total_gb = float(data.get("total_gb", 0) or 0)
                days_valid = int(data.get("days_valid", 0) or 0)
                limit_ip = int(data.get("limit_ip", 0) or 0)
            except (TypeError, ValueError):
                self._send_json({"ok": False, "error": "Некорректные числовые значения лимитов."}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json(vps_ops.update_client_limits_on_server(srv, email, total_gb, days_valid, limit_ip))

        def _handle_reality_settings(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            fp = data.get("fingerprint")
            regen = bool(data.get("regenerate_sid", False))
            res = vps_ops.update_reality_settings_on_server(srv, fingerprint=fp, regenerate_sid=regen)
            if res.get("ok"):
                with app.lock:
                    if srv.id in app.server_cache and isinstance(app.server_cache[srv.id].get("inbound"), dict):
                        app.server_cache[srv.id]["inbound"]["fp"] = res["fp"]
                        app.server_cache[srv.id]["inbound"]["sid"] = res["sid"]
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
            try:
                lines = int(data.get("lines", 80) or 80)
            except (TypeError, ValueError):
                self._send_json({"ok": False, "error": "Некорректное количество строк логов."}, HTTPStatus.BAD_REQUEST)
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
            self._send_json(vps_ops.restore_server_db(srv, folder, app.backups_dir))

        def _handle_ru_policy(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            block_ru = bool(data.get("block_ru", True))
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
            force = bool(data.get("force", False))
            res = vps_ops.switch_donor_for_server(srv, new_donor, force=force)
            if res.get("ok"):
                with app.lock:
                    if srv.id in app.server_cache and isinstance(app.server_cache[srv.id].get("inbound"), dict):
                        app.server_cache[srv.id]["inbound"]["sni"] = res["sni"]
            self._send_json(res)

        def _handle_backup(self, data: Dict[str, Any]) -> None:
            srv = self._resolve_server(data)
            if not srv:
                return
            res = vps_ops.backup_server_db(srv, app.backups_dir)
            if res.get("ok"):
                try:
                    rel_db = (Path(res["path"]) / "x-ui.db").resolve().relative_to(app.backups_dir.resolve())
                    res["download_url"] = f"/api/backup/download?token={app.token}&path={rel_db.as_posix()}"
                except Exception:
                    pass
            self._send_json(res)

        def _handle_scan(self, data: Dict[str, Any]) -> None:
            custom_raw = str(data.get("domains") or data.get("domain") or "").strip()
            if custom_raw:
                domains = [
                    d.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0].strip()
                    for d in re.split(r"[\s,;]+", custom_raw)
                    if d.strip()
                ]
            else:
                region = str(data.get("region") or "nl").strip().lower()
                domains = get_candidates_by_region(region)

            domains = list(dict.fromkeys(domains))[:50]
            if not domains:
                self._send_json({"ok": False, "error": "Список доменов для сканирования пуст."}, HTTPStatus.BAD_REQUEST)
                return

            scanner = RealityScanner(timeout=3.5, max_workers=12)
            results = scanner.scan_domain_list(domains)
            self._send_json({
                "ok": True,
                "count": len(results),
                "results": [asdict(r) for r in results],
            })

        def _handle_qr(self, data: Dict[str, Any]) -> None:
            text = str(data.get("data") or "").strip()
            if not text:
                self._send_json({"ok": False, "error": "Нет текста для генерации QR-кода."}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json({"ok": True, "svg": vps_ops.make_qr_svg(text)})

        def _handle_qr_png(self, data: Dict[str, Any]) -> None:
            text = str(data.get("data") or "").strip()
            if not text:
                self._send_json({"ok": False, "error": "Нет текста для PNG QR-кода."}, HTTPStatus.BAD_REQUEST)
                return
            self._send_bytes(HTTPStatus.OK, vps_ops.make_qr_png_bytes(text), "image/png")

        def _handle_happ_launch(self) -> None:
            link, _ = generate_happ_turbo_link()
            try:
                _open_uri_os(link)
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
        allow_reuse_address = True
        daemon_threads = True

    httpd = _ReusableServer(("127.0.0.1", bind_port), _make_handler(app))
    app.httpd = httpd
    app.port = int(httpd.server_address[1])
    return app
