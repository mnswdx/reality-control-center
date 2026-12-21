"""
Серверные SSH/SCP операции для веб-панели Reality Control Center.
Позволяет импортировать реквизиты и телеметрию VPS, управлять клиентами и лимитами,
включать sniffing, менять SNI и параметры REALITY, переключать block russia,
читать логи, создавать консистентные бэкапы (SQLite backup API) и откатывать x-ui.db.
"""

import base64
import concurrent.futures
from dataclasses import asdict
import datetime
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import sqlite3
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse

import qrcode
import qrcode.image.svg

from control_center.config import (
    KNOWN_CDN_HEADERS,
    RadarConfig,
    ServerProfile,
    normalize_panel_path,
    update_existing_server_fields,
    validate_active_donor,
    validate_port,
    validate_ssh_user,
    validate_vps_host,
)
from control_center.scanner import DonorScanResult, RealityScanner, is_ru_zone_domain
from control_center.switcher import apply_donor_on_server, evaluate_donor_scan
from control_center.xui_remote import REMOTE_XUI_COMMON_PY, build_xui_mutation_script

ALLOWED_FINGERPRINTS = ("chrome", "firefox", "safari", "ios", "android", "edge", "random", "360", "qq")
MAX_QR_BYTES = 2500


def _safe_backup_slug(vps_ip: str) -> str:
    """Преобразует IPv4/IPv6/hostname в безопасный префикс каталога (без ':' на Windows)."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", (vps_ip or "server").strip()) or "server"


def _scp_remote_target(user: str, host: str, remote_path: str) -> str:
    """Формирует корректный адрес назначения для scp с поддержкой IPv6 в [...]."""
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{user}@{host_part}:{remote_path}"


def _build_ssh_install_cmd(pub_text: str) -> str:
    """Формирует безопасную POSIX shell-команду добавления ключа в authorized_keys с проверкой '\\n'."""
    q_pub = shlex.quote(pub_text.strip())
    return (
        "umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
        "touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
        f"(grep -qxF {q_pub} ~/.ssh/authorized_keys || "
        "(([ ! -s ~/.ssh/authorized_keys ] || [ -z \"$(tail -c 1 ~/.ssh/authorized_keys)\" ] || printf '\\n' >> ~/.ssh/authorized_keys) "
        f"&& printf '%s\\n' {q_pub} >> ~/.ssh/authorized_keys))"
    )


def _validate_qr_payload(data: str) -> str:
    if not data or not isinstance(data, str):
        raise ValueError("Пустые данные для QR-кода.")
    if len(data.encode("utf-8")) > MAX_QR_BYTES:
        raise ValueError(f"Текст слишком длинный для QR-кода (максимум {MAX_QR_BYTES} байт).")
    return data


def make_qr_svg(data: str) -> str:
    """Генерирует контрастный локальный SVG QR-код в виде строки."""
    clean = _validate_qr_payload(data)
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(clean)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8").replace('fill="#000000"', 'fill="#0f172a"')


def make_qr_png_bytes(data: str) -> bytes:
    """Генерирует чёткий PNG QR-код на белом фоне для отправки в Telegram и мессенджеры."""
    clean = _validate_qr_payload(data)
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=3,
    )
    qr.add_data(clean)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _is_passwordless_key(priv_path: Path) -> bool:
    """Проверяет, что приватный SSH-ключ расшифровывается пустой парольной фразой."""
    try:
        probe = subprocess.run(
            ["ssh-keygen", "-y", "-P", "", "-f", str(priv_path)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return probe.returncode == 0
    except Exception:
        return False


def _resolve_effective_ssh_key(profile: ServerProfile) -> Optional[str]:
    """Возвращает явно заданный SSH-ключ профиля или (если не задан) беспарольный ключ из ~/.ssh."""
    if profile.ssh_key:
        return profile.ssh_key if os.path.exists(profile.ssh_key) else None
    ssh_dir = Path.home() / ".ssh"
    for name in ("id_ed25519_radar", "id_ed25519", "id_rsa"):
        priv = ssh_dir / name
        if priv.exists() and Path(f"{priv}.pub").exists() and _is_passwordless_key(priv):
            return str(priv)
    return None


def _validated_profile_target(profile: ServerProfile) -> Tuple[str, str, int]:
    """Повторно валидирует host/user/port прямо перед формированием аргументов ssh/scp."""
    host = validate_vps_host(profile.vps_ip)
    user = validate_ssh_user(profile.ssh_user)
    port = validate_port(profile.ssh_port, 22, "ssh_port")
    return host, user, port


def _ssh_base_args(profile: ServerProfile, batch: bool = True, timeout_sec: int = 8) -> List[str]:
    host, user, port = _validated_profile_target(profile)
    args = [
        "ssh",
        "-o", f"ConnectTimeout={timeout_sec}",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(port),
    ]
    if batch:
        args.extend(["-o", "BatchMode=yes"])
    eff_key = _resolve_effective_ssh_key(profile)
    if eff_key:
        args.extend(["-i", eff_key, "-o", "IdentitiesOnly=yes"])
    args.extend(["--", f"{user}@{host}"])
    return args


def _scp_base_args(profile: ServerProfile, timeout_sec: int = 8) -> List[str]:
    _, _, port = _validated_profile_target(profile)
    args = [
        "scp",
        "-o", f"ConnectTimeout={timeout_sec}",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "BatchMode=yes",
        "-P", str(port),
    ]
    eff_key = _resolve_effective_ssh_key(profile)
    if eff_key:
        args.extend(["-i", eff_key, "-o", "IdentitiesOnly=yes"])
    return args


def run_ssh_python(
    profile: ServerProfile,
    py_code: str,
    args: Optional[List[str]] = None,
    timeout: int = 20,
) -> Dict[str, Any]:
    """Запускает Python-скрипт на удалённом VPS через stdin (без лимита длины командной строки Windows)."""
    arg_str = " ".join(shlex.quote(str(a)) for a in (args or []))
    loader = "import sys,base64;exec(base64.b64decode(sys.stdin.read()).decode('utf-8'),{'__name__':'__main__'})"
    remote_cmd = f"python3 -c {shlex.quote(loader)}" + (f" {arg_str}" if arg_str else "")
    clean_code = (py_code or "").replace("\r\n", "\n")
    encoded_code = base64.b64encode(clean_code.encode("utf-8")).decode("ascii")
    cmd = _ssh_base_args(profile, batch=True) + [remote_cmd]

    try:
        res = subprocess.run(
            cmd,
            input=encoded_code,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "needs_key": False, "error": "Таймаут SSH-соединения с сервером."}
    except Exception as e:
        return {"ok": False, "needs_key": False, "error": f"Ошибка запуска SSH: {e}"}

    stdout = (res.stdout or "").strip()
    stderr = (res.stderr or "").strip()

    if res.returncode != 0:
        combined = stderr + "\n" + stdout
        detail = (stderr or stdout).splitlines()[-1] if (stderr or stdout) else f"Код ошибки {res.returncode}"
        if "Host key verification failed" in combined or "REMOTE HOST IDENTIFICATION HAS CHANGED" in combined:
            return {
                "ok": False,
                "needs_key": False,
                "host_key_mismatch": True,
                "error": (
                    f"Ключ хоста SSH для {profile.vps_ip} изменился или не прошёл проверку ({detail}). "
                    f"Если вы переустанавливали VPS, выполните: ssh-keygen -R {profile.vps_ip}"
                ),
            }
        auth_fail = any(
            marker in combined
            for marker in ("Permission denied", "Authentication failed")
        )
        if auth_fail:
            return {
                "ok": False,
                "needs_key": True,
                "error": f"Сервер требует пароль или ключ не принят ({detail}). Нажмите «Привязать SSH-ключ».",
            }
        return {"ok": False, "needs_key": False, "error": stderr or stdout or f"Код ошибки {res.returncode}"}

    return {"ok": True, "needs_key": False, "stdout": stdout, "stderr": stderr}


def _run_vps_json(
    profile: ServerProfile,
    py_code: str,
    args: Optional[List[str]] = None,
    timeout: int = 25,
) -> Dict[str, Any]:
    """Выполняет удалённый Python-скрипт и декодирует последнюю JSON-строку (устойчиво к MOTD)."""
    res = run_ssh_python(profile, py_code, args=args, timeout=timeout)
    if not res["ok"]:
        return res
    raw_out = (res["stdout"] or "").strip()
    try:
        last_line = raw_out.splitlines()[-1] if raw_out else ""
        return json.loads(last_line)
    except Exception as e:
        return {"ok": False, "needs_key": False, "error": f"Ошибка ответа VPS: {e}"}


def _run_xui_inbound_mutation(
    profile: ServerProfile,
    mutation_body: str,
    args: Optional[List[str]] = None,
    timeout: int = 25,
) -> Dict[str, Any]:
    """Выполняет атомарную SQLite-мутацию активного VLESS inbound с корректной остановкой и проверкой x-ui/xray."""
    py_code = build_xui_mutation_script(mutation_body, need_inbound=True)
    return _run_vps_json(profile, py_code, args=args, timeout=timeout)


def ensure_local_ssh_key(preferred_path: Optional[str] = None) -> Tuple[str, str]:
    """Возвращает валидную беспарольную пару (private_key_path, public_key_text); при битом id_ed25519_radar пересоздаёт."""
    ssh_dir = Path.home() / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)

    candidates: List[Path] = []
    if preferred_path:
        candidates.append(Path(preferred_path))
    candidates.extend([ssh_dir / "id_ed25519_radar", ssh_dir / "id_ed25519", ssh_dir / "id_rsa"])

    for priv in candidates:
        pub = Path(f"{priv}.pub")
        if priv.exists() and _is_passwordless_key(priv):
            if pub.exists():
                pub_txt = pub.read_text(encoding="utf-8", errors="ignore").strip()
                if pub_txt:
                    return str(priv), pub_txt
            # Если приватный ключ живой и беспарольный, а .pub пропал — восстанавливаем .pub
            try:
                pub_out = subprocess.check_output(
                    ["ssh-keygen", "-y", "-P", "", "-f", str(priv)],
                    text=True,
                    timeout=5,
                ).strip()
                if pub_out:
                    pub.write_text(pub_out + "\n", encoding="utf-8")
                    return str(priv), pub_out
            except Exception:
                pass

    # Ищем свободный/безопасный ключ исключительно под id_ed25519_radar (пользовательские ключи не перезаписываем)
    priv = ssh_dir / "id_ed25519_radar"
    pub = ssh_dir / "id_ed25519_radar.pub"
    if not (priv.exists() and pub.exists() and _is_passwordless_key(priv)):
        for p in (priv, pub):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "reality-radar-gui", "-f", str(priv)],
            check=True,
            capture_output=True,
            text=True,
        )
    return str(priv), pub.read_text(encoding="utf-8").strip()


def check_ssh_key_auth(profile: ServerProfile, install_key: Optional[str] = None) -> Dict[str, Any]:
    """Проверяет беспарольный вход по SSH-ключу на VPS (учитывает явно установленный install_key)."""
    def _fail(needs_key: bool, key_path: str, pub: str, err: str) -> Dict[str, Any]:
        return {
            "ok": False,
            "needs_key": needs_key,
            "ssh_key": key_path,
            "pub_key": pub,
            "install_cmd": _build_ssh_install_cmd(pub) if pub else "",
            "error": err,
        }

    def _read_pub(key_path: str) -> str:
        pf = Path(f"{key_path}.pub")
        return pf.read_text(encoding="utf-8", errors="ignore").strip() if pf.exists() else ""

    cand_install = (install_key or "").strip()
    if cand_install and cand_install != (profile.ssh_key or "").strip():
        cand_path = Path(cand_install)
        if cand_path.exists() and _is_passwordless_key(cand_path):
            probe_profile = ServerProfile.from_dict({**profile.__dict__, "ssh_key": cand_install})
            res_cand = run_ssh_python(probe_profile, "print('SSH_OK')", timeout=10)
            if res_cand["ok"] and "SSH_OK" in res_cand["stdout"]:
                profile.ssh_key = cand_install
                update_existing_server_fields(profile.id, expected_ip=profile.vps_ip, ssh_key=cand_install)
                return {"ok": True, "ssh_key": cand_install, "pub_key": _read_pub(cand_install)}

    explicit_key = (profile.ssh_key or "").strip()
    if explicit_key:
        if not os.path.exists(explicit_key):
            _, pub_fb = ensure_local_ssh_key(None)
            return _fail(True, explicit_key, pub_fb, f"Указанный SSH-ключ не найден: {explicit_key}. Можно привязать беспарольный ключ панели.")
        pub_text = _read_pub(explicit_key)
        if not pub_text and _is_passwordless_key(Path(explicit_key)):
            try:
                pub_text = subprocess.check_output(["ssh-keygen", "-y", "-P", "", "-f", explicit_key], text=True, timeout=5).strip()
            except Exception:
                pub_text = ""
        res = run_ssh_python(profile, "print('SSH_OK')", timeout=10)
        if res["ok"] and "SSH_OK" in res["stdout"]:
            return {"ok": True, "ssh_key": explicit_key, "pub_key": pub_text}
        if not _is_passwordless_key(Path(explicit_key)):
            _, pub_fb = ensure_local_ssh_key(None)
            return _fail(
                True, explicit_key, pub_fb,
                f"Указанный ключ {explicit_key} защищён парольной фразой. Нажмите «Привязать SSH-ключ», чтобы создать и привязать беспарольный ключ.",
            )
        return _fail(bool(res.get("needs_key", False)), explicit_key, pub_text, res.get("error", ""))

    priv_path, pub_text = ensure_local_ssh_key(None)
    res = run_ssh_python(ServerProfile.from_dict({**profile.__dict__, "ssh_key": priv_path}), "print('SSH_OK')", timeout=10)
    if res["ok"] and "SSH_OK" in res["stdout"]:
        if profile.ssh_key != priv_path:
            profile.ssh_key = priv_path
            update_existing_server_fields(profile.id, expected_ip=profile.vps_ip, ssh_key=priv_path)
        return {"ok": True, "ssh_key": priv_path, "pub_key": pub_text}
    return _fail(bool(res.get("needs_key", False)), priv_path, pub_text, res.get("error", ""))


def _ps_single_quote(val: str) -> str:
    return "'" + str(val).replace("'", "''") + "'"


def launch_ssh_key_install(profile: ServerProfile) -> Dict[str, Any]:
    """Открывает на Windows консольное окно SSH через безопасный PowerShell -EncodedCommand без cmd.exe."""
    host, user, port = _validated_profile_target(profile)
    priv_path, pub_text = ensure_local_ssh_key(profile.ssh_key)
    install_snippet = _build_ssh_install_cmd(pub_text)
    remote_install = f"{install_snippet} && echo === SSH_KEY_INSTALLED_OK ==="
    if os.name == "nt":
        b64_cmd = base64.b64encode(remote_install.encode("utf-8")).decode("ascii")
        safe_remote = f"echo {b64_cmd} | base64 -d | sh"
        target_arg = f"{user}@{host}"
        ps_script = "\n".join([
            f"$Host.UI.RawUI.WindowTitle = {_ps_single_quote(f'Привязка SSH-ключа к {host}')}",
            f"Write-Host {_ps_single_quote(f'Введите пароль от {host} один раз — ключ пропишется автоматически')}",
            (
                f"& ssh -p {port} "
                "-o StrictHostKeyChecking=accept-new "
                "-o PubkeyAuthentication=no "
                "-o PreferredAuthentications=password,keyboard-interactive "
                f"-- {_ps_single_quote(target_arg)} {_ps_single_quote(safe_remote)}"
            ),
            "if ($LASTEXITCODE -eq 0) { Write-Host 'Готово! Окно закроется автоматически...'; Start-Sleep -Seconds 2 } else { Read-Host 'Ошибка. Нажмите Enter для закрытия' }",
        ])
        encoded_ps = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
        subprocess.Popen(
            ["powershell", "-NoProfile", "-EncodedCommand", encoded_ps],
            creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
        return {
            "ok": True,
            "started": True,
            "ssh_key": priv_path,
            "install_cmd": install_snippet,
            "message": f"Открыто окно для однократного ввода пароля к {host}.",
        }
    return {
        "ok": False,
        "started": False,
        "ssh_key": priv_path,
        "install_cmd": install_snippet,
        "message": "Авто-окно поддерживается только в Windows. Выполните команду на сервере вручную.",
    }


def _build_vless_uri(
    uid: str,
    host_ip: str,
    port: int,
    pbk: str,
    fp: str,
    sni: str,
    sid: str,
    flow: str,
    remark: str,
    email: str,
) -> str:
    """Единая сборка VLESS-REALITY URI с поддержкой IPv6 ([...]) и полным URL-кодированием параметров."""
    clean_host = host_ip.strip()
    if ":" in clean_host and not clean_host.startswith("["):
        host_part = f"[{clean_host}]"
    else:
        host_part = clean_host
    query = urllib.parse.urlencode(
        {
            "type": "tcp",
            "security": "reality",
            "pbk": pbk or "",
            "fp": fp or "chrome",
            "sni": sni or "",
            "sid": sid or "",
            "spx": "/",
            "flow": flow or "xtls-rprx-vision",
        },
        quote_via=urllib.parse.quote,
    )
    tag = urllib.parse.quote(f"{remark or 'Reality'}-{email}")
    return f"vless://{urllib.parse.quote(uid or '', safe='')}@{host_part}:{int(port)}?{query}#{tag}"


def import_server_state(profile: ServerProfile) -> Dict[str, Any]:
    """Читает состояние, sniffing/domainStrategy и телеметрию с VPS (устойчиво к MOTD)."""
    py_code = REMOTE_XUI_COMMON_PY + r"""
out = {
    "creds": {},
    "creds_file_found": False,
    "panel_port": None,
    "panel_path": None,
    "panel_username": None,
    "panel_password_hashed": False,
    "ru_policy": "unknown",
    "ads_policy": "unknown",
    "domain_strategy": "AsIs",
    "sniffing": {"enabled": False, "destOverride": []},
    "inbound": None,
    "clients": [],
    "telemetry": {},
}

tel = {"cpu_pct": 0.0, "ram_used_mb": 0, "ram_total_mb": 0, "ram_pct": 0.0, "disk_used_gb": 0.0, "disk_total_gb": 0.0, "disk_pct": 0.0, "uptime_str": "", "xui_active": False, "xray_active": False, "xray_version": "", "active_conns": 0}
try:
    def _read_cpu():
        with open("/proc/stat", "r") as f:
            parts = f.readline().split()[1:8]
        vals = [int(x) for x in parts]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return idle, sum(vals)
    i1, t1 = _read_cpu()
    time.sleep(0.15)
    i2, t2 = _read_cpu()
    dt = max(1, t2 - t1)
    tel["cpu_pct"] = round(max(0.0, min(100.0, (1.0 - (i2 - i1) / dt) * 100.0)), 1)
    tel["cpu_cores"] = os.cpu_count() or 1
    with open("/proc/loadavg", "r") as f:
        tel["load_1m"] = f.read().split()[0]
except Exception:
    pass

try:
    mem = {}
    with open("/proc/meminfo", "r") as f:
        for line in f:
            k, v = line.split(":", 1)
            mem[k] = int(v.strip().split()[0])
    total_kb = mem.get("MemTotal", 0)
    avail_kb = mem.get("MemAvailable", mem.get("MemFree", 0))
    if total_kb > 0:
        used_kb = max(0, total_kb - avail_kb)
        tel["ram_total_mb"] = round(total_kb / 1024)
        tel["ram_used_mb"] = round(used_kb / 1024)
        tel["ram_pct"] = round(used_kb / total_kb * 100.0, 1)
except Exception:
    pass

try:
    st = os.statvfs("/")
    total_b = st.f_blocks * st.f_frsize
    free_b = st.f_bavail * st.f_frsize
    used_b = max(0, total_b - free_b)
    if total_b > 0:
        tel["disk_total_gb"] = round(total_b / (1024**3), 1)
        tel["disk_used_gb"] = round(used_b / (1024**3), 1)
        tel["disk_pct"] = round(used_b / total_b * 100.0, 1)
except Exception:
    pass

try:
    with open("/proc/uptime", "r") as f:
        secs = int(float(f.read().split()[0]))
    days, rem = divmod(secs, 86400)
    hrs, rem = divmod(rem, 3600)
    mins = rem // 60
    tel["uptime_str"] = f"{days}д {hrs}ч {mins}м" if days else f"{hrs}ч {mins}м"
except Exception:
    pass

try:
    xui_st = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip()
    tel["xui_active"] = (xui_st == "active")
    tel["xray_active"] = is_xray_running()
    xb = find_xray_bin()
    if xb:
        vo = subprocess.run([xb, "version"], capture_output=True, text=True).stdout.splitlines()
        if vo:
            tel["xray_version"] = vo[0].strip()
except Exception:
    pass

for creds_path in ("/root/reality-forge-credentials.txt", os.path.expanduser("~/reality-forge-credentials.txt")):
    if os.path.exists(creds_path):
        out["creds_file_found"] = True
        with open(creds_path, encoding="utf-8", errors="ignore") as cf:
            txt = cf.read()
        m_port = re.search(r"Локальный порт:\s*(\d+)", txt)
        m_path = re.search(r"Секретный URL-путь:\s*(\S+)", txt)
        m_user = re.search(r"Логин:\s*(\S+)", txt)
        m_pass = re.search(r"Пароль:\s*(\S+)", txt)
        if m_port: out["creds"]["panel_local_port"] = int(m_port.group(1))
        if m_path: out["creds"]["panel_path"] = m_path.group(1)
        if m_user: out["creds"]["panel_username"] = m_user.group(1)
        if m_pass: out["creds"]["panel_password"] = m_pass.group(1)
        break

db_path = "/etc/x-ui/x-ui.db"
if os.path.exists(db_path):
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        cur = conn.cursor()

        def get_setting(k):
            row = cur.execute("SELECT value FROM settings WHERE key=? ORDER BY id ASC LIMIT 1", (k,)).fetchone()
            return row[0] if row else None

        wp = get_setting("webPort")
        wb = get_setting("webBasePath")
        if wp and str(wp).isdigit():
            out["panel_port"] = int(wp)
        if wb is not None:
            wb = "/" + str(wb).strip("/") + "/"
            out["panel_path"] = wb if wb != "//" else "/"

        if table_exists(cur, "users"):
            u_row = cur.execute("SELECT username, password FROM users ORDER BY id ASC LIMIT 1").fetchone()
            if u_row:
                if u_row[0] and str(u_row[0]).strip():
                    out["panel_username"] = str(u_row[0]).strip()
                raw_pw = str(u_row[1] or "")
                if raw_pw.startswith(("$2a$", "$2b$", "$2y$", "$argon2", "$pbkdf2")):
                    out["panel_password_hashed"] = True
                elif raw_pw.strip() and not out["creds"].get("panel_password"):
                    out["creds"]["panel_password"] = raw_pw.strip()

        xtpl = get_setting("xrayTemplateConfig")
        if xtpl:
            try:
                routing_obj = json.loads(xtpl).get("routing") or {}
                out["domain_strategy"] = routing_obj.get("domainStrategy") or "AsIs"
                routing_rules = routing_obj.get("rules") or []
                out["ru_policy"] = "block" if any(is_ru_routing_rule(r) for r in routing_rules) else "allow"
                out["ads_policy"] = "block" if any(is_ads_routing_rule(r) for r in routing_rules) else "allow"
            except Exception:
                pass

        best = pick_best_vless_inbound(cur)
        if best:
            inb_id, remark, port, s_raw, st_raw, sn_raw = best
            settings = safe_json_loads(s_raw, "inbounds.settings")
            stream = safe_json_loads(st_raw, "inbounds.stream_settings")
            sn = safe_json_loads(sn_raw, "inbounds.sniffing", allow_empty=True)
            out["sniffing"] = {"enabled": bool(sn.get("enabled")), "destOverride": sn.get("destOverride") or []}
            r_set = stream.get("realitySettings") or {}
            r_sub = r_set.get("settings") or {}
            sni = (r_set.get("serverNames") or [""])[0] or (r_set.get("dest", "").split(":")[0])
            sid = (r_set.get("shortIds") or [""])[0]
            fp = r_sub.get("fingerprint") or "chrome"
            pbk = derive_pbk(r_set, r_sub)

            try:
                ss_out = subprocess.run(["ss", "-Htan", "state", "established", f"( sport = :{port} )"], capture_output=True, text=True).stdout
                tel["active_conns"] = len([ln for ln in ss_out.splitlines() if ln.strip()])
            except Exception:
                pass

            traffics = {}
            if cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='client_traffics'").fetchone():
                for tr in cur.execute("SELECT email, up, down, enable, expiry_time, total FROM client_traffics WHERE inbound_id=?", (inb_id,)).fetchall():
                    traffics[tr[0]] = {"up": tr[1] or 0, "down": tr[2] or 0, "enable": bool(tr[3]), "expiry_time": tr[4] or 0, "total": tr[5] or 0}

            inb_en_row = cur.execute("SELECT enable FROM inbounds WHERE id=?", (inb_id,)).fetchone()
            out["inbound"] = {
                "id": inb_id,
                "remark": remark or "Reality",
                "port": port,
                "enable": bool(inb_en_row[0]) if inb_en_row else True,
                "sni": sni,
                "pbk": pbk,
                "sid": sid,
                "fp": fp,
            }
            v3_by_email = {}
            v3_attached_rows = []
            ci_flow_by_cid = {}
            if table_exists(cur, "clients"):
                c_cols = {r[1] for r in get_table_info(cur, "clients")}
                sel_fields = [f for f in ("id", "email", "uuid", "sub_id", "flow", "limit_ip", "total_gb", "expiry_time", "enable") if f in c_cols]
                if "email" in sel_fields:
                    rows_v3 = cur.execute(f"SELECT {', '.join(sel_fields)} FROM clients").fetchall()
                    attached_cids = set()
                    if "id" in sel_fields and table_exists(cur, "client_inbounds"):
                        ci_cols_imp = {r[1] for r in get_table_info(cur, "client_inbounds")}
                        if "flow_override" in ci_cols_imp:
                            for cid_r, fo_r in cur.execute("SELECT client_id, flow_override FROM client_inbounds WHERE inbound_id=?", (inb_id,)).fetchall():
                                attached_cids.add(cid_r)
                                ci_flow_by_cid[cid_r] = str(fo_r or "")
                        else:
                            attached_cids = {r[0] for r in cur.execute("SELECT client_id FROM client_inbounds WHERE inbound_id=?", (inb_id,)).fetchall()}
                    for r_v3 in rows_v3:
                        rec = dict(zip(sel_fields, r_v3))
                        em_v3 = str(rec.get("email") or "").strip()
                        if em_v3:
                            if rec.get("id") in ci_flow_by_cid and ci_flow_by_cid[rec["id"]]:
                                rec["flow"] = ci_flow_by_cid[rec["id"]]
                            v3_by_email[em_v3] = rec
                            if rec.get("id") in attached_cids:
                                v3_attached_rows.append(rec)

            raw_clients = [c for c in (settings.get("clients") or []) if isinstance(c, dict)]
            seen_emails = {str(c.get("email") or "").strip() for c in raw_clients if str(c.get("email") or "").strip()}
            for rec in v3_attached_rows:
                em_v3 = str(rec.get("email") or "").strip()
                if em_v3 and em_v3 not in seen_emails and rec.get("uuid"):
                    raw_clients.append({
                        "id": str(rec.get("uuid") or ""),
                        "email": em_v3,
                        "subId": str(rec.get("sub_id") or ""),
                        "enable": bool(rec.get("enable", True)),
                        "limitIp": int(rec.get("limit_ip") or 0),
                        "totalGB": int(rec.get("total_gb") or 0),
                        "expiryTime": int(rec.get("expiry_time") or 0),
                        "flow": rec.get("flow") or "xtls-rprx-vision",
                    })
                    seen_emails.add(em_v3)

            for c in raw_clients:
                email = str(c.get("email") or "").strip()
                v3_rec = v3_by_email.get(email) if email else None
                if v3_rec is not None:
                    # В 3x-ui v3.x таблицы clients/client_inbounds являются источником истины
                    uid = str(v3_rec.get("uuid") or c.get("id") or "")
                    flow = str(v3_rec.get("flow") or c.get("flow") or "xtls-rprx-vision")
                    base_en = bool(v3_rec.get("enable", True)) if "enable" in v3_rec else bool(c.get("enable", True))
                    c_exp = int(v3_rec.get("expiry_time") or 0) if "expiry_time" in v3_rec else int(c.get("expiryTime") or 0)
                    c_tot = int(v3_rec.get("total_gb") or 0) if "total_gb" in v3_rec else int(c.get("totalGB") or 0)
                    lim_ip = int(v3_rec.get("limit_ip") or 0) if "limit_ip" in v3_rec else int(c.get("limitIp") or 0)
                    sub_id = str(v3_rec.get("sub_id") or c.get("subId") or "")
                else:
                    uid = str(c.get("id") or "")
                    flow = str(c.get("flow") or "xtls-rprx-vision")
                    base_en = bool(c.get("enable", True))
                    c_exp = int(c.get("expiryTime") or 0)
                    c_tot = int(c.get("totalGB") or 0)
                    lim_ip = int(c.get("limitIp") or 0)
                    sub_id = str(c.get("subId") or "")
                stat = traffics.get(email, {"up": 0, "down": 0, "enable": base_en, "expiry_time": 0, "total": 0}) if email else {"up": 0, "down": 0, "enable": base_en, "expiry_time": 0, "total": 0}
                st_exp = int(stat.get("expiry_time") or 0)
                if v3_rec is not None:
                    eff_exp = c_exp if c_exp != 0 else st_exp
                    eff_tot = c_tot
                else:
                    eff_exp = st_exp if st_exp > 0 else (c_exp if c_exp != 0 else st_exp)
                    st_tot = int(stat.get("total") or 0)
                    eff_tot = c_tot if c_tot > 0 else st_tot
                out["clients"].append({
                    "id": uid,
                    "email": email,
                    "subId": sub_id,
                    "enable": base_en and stat["enable"],
                    "up": stat["up"],
                    "down": stat["down"],
                    "limitIp": lim_ip,
                    "totalGB": eff_tot,
                    "expiryTime": eff_exp,
                    "flow": flow,
                })
    except Exception as e:
        out["ok"] = False
        out["error"] = f"Ошибка чтения x-ui.db: {e}"
    finally:
        conn.close()

out["telemetry"] = tel
print(json.dumps(out, ensure_ascii=False))
"""
    data = _run_vps_json(profile, py_code, timeout=22)
    if data.get("ok") is False:
        return data

    inb = data.get("inbound") or {}
    inb_port = int(inb.get("port") or profile.vps_port)
    inb_pbk = str(inb.get("pbk") or "")
    inb_fp = str(inb.get("fp") or "chrome")
    inb_sni = str(inb.get("sni") or profile.active_donor)
    inb_sid = str(inb.get("sid") or "")
    inb_remark = str(inb.get("remark") or "Reality")

    for cl in data.get("clients", []):
        if inb and not cl.get("vless"):
            cl["vless"] = _build_vless_uri(
                uid=str(cl.get("id") or ""),
                host_ip=profile.vps_ip,
                port=inb_port,
                pbk=inb_pbk,
                fp=inb_fp,
                sni=inb_sni,
                sid=inb_sid,
                flow=str(cl.get("flow") or "xtls-rprx-vision"),
                remark=inb_remark,
                email=str(cl.get("email") or cl.get("id") or "client"),
            )
        elif cl.get("vless"):
            host_sub = f"[{profile.vps_ip}]" if ":" in profile.vps_ip and not profile.vps_ip.startswith("[") else profile.vps_ip
            cl["vless"] = cl["vless"].replace("@SERVER_IP:", f"@{host_sub}:")

    creds = data.get("creds") or {}
    patch: Dict[str, Any] = {}

    cand_port: Optional[int] = None
    if data.get("panel_port"):
        cand_port = int(data["panel_port"])
    elif creds.get("panel_local_port"):
        cand_port = int(creds["panel_local_port"])
    if cand_port is not None and 1 <= cand_port <= 65535 and cand_port != int(profile.panel_local_port):
        profile.panel_local_port = cand_port
        patch["panel_local_port"] = cand_port

    raw_path = data.get("panel_path") or creds.get("panel_path")
    if raw_path:
        cand_path = normalize_panel_path(str(raw_path))
        if cand_path != profile.panel_path:
            profile.panel_path = cand_path
            patch["panel_path"] = cand_path

    raw_panel_user = data.get("panel_username") or creds.get("panel_username")
    if raw_panel_user:
        cand_user = str(raw_panel_user).strip()
        if cand_user and cand_user != profile.panel_username:
            profile.panel_username = cand_user
            patch["panel_username"] = cand_user
    if not profile.panel_password and creds.get("panel_password"):
        cand_pass = str(creds["panel_password"]).strip()
        if cand_pass:
            profile.panel_password = cand_pass
            patch["panel_password"] = cand_pass

    if inb.get("sni"):
        try:
            cand_donor = validate_active_donor(str(inb["sni"]), default="")
            if cand_donor != profile.active_donor:
                profile.active_donor = cand_donor
                patch["active_donor"] = cand_donor
        except ValueError:
            pass

    if data.get("ru_policy") in ("block", "allow", "unknown"):
        cand_ru = str(data["ru_policy"])
        if cand_ru != profile.ru_policy:
            profile.ru_policy = cand_ru
            patch["ru_policy"] = cand_ru

    if data.get("ads_policy") in ("block", "allow", "unknown"):
        cand_ads = str(data["ads_policy"])
        if cand_ads != profile.ads_policy:
            profile.ads_policy = cand_ads
            patch["ads_policy"] = cand_ads

    if not profile.ssh_key:
        eff_key = _resolve_effective_ssh_key(profile)
        if eff_key:
            profile.ssh_key = eff_key
            patch["ssh_key"] = eff_key

    if patch:
        updated = update_existing_server_fields(profile.id, expected_ip=profile.vps_ip, **patch)
        if updated:
            profile = updated

    return {"ok": True, "data": data, "profile": profile.__dict__}


def add_client_on_server(profile: ServerProfile, raw_name: str) -> Dict[str, Any]:
    """Добавляет нового VLESS-REALITY клиента к существующему inbound (с защитой от дубля в client_traffics)."""
    clean_name = (raw_name or "").strip()
    if not clean_name or not re.fullmatch(r"[A-Za-z0-9._@-]+", clean_name) or clean_name.startswith("-"):
        return {
            "ok": False,
            "error": "Имя клиента должно содержать только латиницу, цифры и символы ._@- (без пробелов и ведущего '-').",
        }

    mutation = r"""
client_name = sys.argv[1]
clients = settings.setdefault("clients", [])
exists_in_v3 = table_exists(cur, "clients") and bool(cur.execute("SELECT 1 FROM clients WHERE email = ? LIMIT 1", (client_name,)).fetchone())
exists_in_other_inbound = False
for other_raw, in cur.execute("SELECT settings FROM inbounds WHERE id != ?", (inbound_id,)).fetchall():
    try:
        other_obj = json.loads(other_raw) if other_raw else {}
    except Exception:
        other_obj = {}
    if isinstance(other_obj, dict) and any(isinstance(c, dict) and c.get("email") == client_name for c in (other_obj.get("clients") or [])):
        exists_in_other_inbound = True
        break
if exists_in_v3 or exists_in_other_inbound or any(isinstance(c, dict) and c.get("email") == client_name for c in clients):
    emit({"ok": False, "error": f"Клиент '{client_name}' уже существует"})
else:
    new_uuid = str(uuid.uuid4())
    new_sub = secrets.token_hex(8)
    new_client_obj = {
        "id": new_uuid,
        "flow": "xtls-rprx-vision",
        "email": client_name,
        "limitIp": 0,
        "totalGB": 0,
        "expiryTime": 0,
        "enable": True,
        "tgId": "",
        "subId": new_sub,
        "reset": 0,
    }
    clients.append(new_client_obj)
    save_settings()
    if table_exists(cur, "client_traffics"):
        existing_tr = cur.execute("SELECT id FROM client_traffics WHERE email = ? ORDER BY id ASC LIMIT 1", (client_name,)).fetchone()
        if existing_tr:
            cur.execute("UPDATE client_traffics SET inbound_id = ?, enable = 1, up = 0, down = 0, expiry_time = 0, total = 0, reset = 0 WHERE id = ?", (inbound_id, existing_tr[0]))
        else:
            cur.execute("INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) VALUES (?, 1, ?, 0, 0, 0, 0, 0)", (inbound_id, client_name))
    sync_client_v3_tables(cur, inbound_id, new_client_obj, overwrite_existing=True)
    if table_exists(cur, "clients"):
        c_cols_chk = {r[1] for r in get_table_info(cur, "clients")}
        for other_c in clients[:-1]:
            if isinstance(other_c, dict) and str(other_c.get("email") or "").strip():
                if _v3_find_id(cur, c_cols_chk, str(other_c.get("email") or "").strip(), str(other_c.get("id") or "").strip()) is None:
                    sync_client_v3_tables(cur, inbound_id, other_c, overwrite_existing=False)
    conn.commit()

    r_set = stream.get("realitySettings") or {}
    r_sub = r_set.get("settings") or {}
    pbk = derive_pbk(r_set, r_sub)
    sni = (r_set.get("serverNames") or [""])[0] or (r_set.get("dest", "").split(":")[0])
    sid = (r_set.get("shortIds") or [""])[0]
    fp = r_sub.get("fingerprint") or "chrome"
    emit({
        "ok": True,
        "uuid": new_uuid,
        "email": client_name,
        "subId": new_sub,
        "pbk": pbk,
        "sid": sid,
        "sni": sni,
        "fp": fp,
        "port": port,
        "remark": remark or "Reality",
    })
"""
    info = _run_xui_inbound_mutation(profile, mutation, args=[clean_name], timeout=25)
    if not info.get("ok"):
        return info

    vless = _build_vless_uri(
        uid=info["uuid"],
        host_ip=profile.vps_ip,
        port=int(info["port"]),
        pbk=info["pbk"],
        fp=info.get("fp", "chrome"),
        sni=info["sni"],
        sid=info["sid"],
        flow="xtls-rprx-vision",
        remark=info.get("remark", "Reality"),
        email=info["email"],
    )
    info["vless"] = vless
    info["qr_svg"] = make_qr_svg(vless)
    return info


def remove_client_on_server(profile: ServerProfile, email: str) -> Dict[str, Any]:
    """Удаляет клиента по email или UUID из inbound и таблицы client_traffics."""
    target = (email or "").strip()
    if not target:
        return {"ok": False, "error": "Не указан идентификатор клиента"}

    mutation = r"""
target_id = sys.argv[1]
target_c, in_settings = find_inbound_client_record(cur, inbound_id, settings, target_id)
if target_c is None:
    emit({"ok": False, "error": f"Клиент '{target_id}' не найден"})
elif count_inbound_clients(cur, inbound_id, settings) <= 1:
    emit({"ok": False, "error": "Нельзя удалить последнего единственного клиента"})
else:
    clients = settings.get("clients") or []
    removed_emails = {str(c.get("email") or "") for c in clients if match_client(c, target_id) and c.get("email")}
    if target_c.get("email"):
        removed_emails.add(str(target_c["email"]))
    match_keys = removed_emails | {target_id}
    new_clients = [c for c in clients if not any(match_client(c, mk) for mk in match_keys)]
    if len(new_clients) != len(clients):
        settings["clients"] = new_clients
        save_settings()
    else:
        stop_xui_for_write()
    if removed_emails and table_exists(cur, "client_traffics"):
        for rem_em in removed_emails:
            cur.execute("DELETE FROM client_traffics WHERE inbound_id = ? AND email = ?", (inbound_id, rem_em))
    for rem_key in (removed_emails or {target_id}):
        delete_client_v3_tables(cur, inbound_id, rem_key)
    conn.commit()
    emit({"ok": True})
"""
    return _run_xui_inbound_mutation(profile, mutation, args=[target], timeout=25)


def toggle_client_on_server(profile: ServerProfile, email: str, enable: bool) -> Dict[str, Any]:
    """Включает или временно отключает клиента на VPS (по email или UUID) без удаления UUID и статистики."""
    target = (email or "").strip()
    if not target:
        return {"ok": False, "error": "Не указан идентификатор клиента"}

    mutation = r"""
target_id = sys.argv[1]
want_enable = sys.argv[2] == "1"
target_c, in_settings = find_inbound_client_record(cur, inbound_id, settings, target_id)
if target_c is None:
    emit({"ok": False, "error": f"Клиент '{target_id}' не найден"})
else:
    target_c["enable"] = want_enable
    found_email = str(target_c.get("email") or "")
    stop_xui_for_write()
    if in_settings:
        save_settings()
    if found_email and table_exists(cur, "client_traffics"):
        cur.execute("UPDATE client_traffics SET enable = ? WHERE inbound_id = ? AND email = ?", (1 if want_enable else 0, inbound_id, found_email))
    set_client_v3_enable(cur, inbound_id, target_c, want_enable)
    conn.commit()
    emit({"ok": True, "email": found_email or target_id, "enable": want_enable})
"""
    return _run_xui_inbound_mutation(profile, mutation, args=[target, "1" if enable else "0"], timeout=25)


def update_client_limits_on_server(
    profile: ServerProfile,
    email: str,
    total_gb: float = 0.0,
    days_valid: int = 0,
    limit_ip: int = 0,
    after_first: bool = False,
) -> Dict[str, Any]:
    """Обновляет квоту трафика (GB), срок (фиксированный или отложенный при after_first) и лимит IP."""
    target = (email or "").strip()
    if not target:
        return {"ok": False, "error": "Не указан идентификатор клиента"}

    if isinstance(total_gb, bool):
        return {"ok": False, "error": "Квота трафика (GB) должна быть числом"}
    try:
        gb_val = float(total_gb)
    except (TypeError, ValueError, OverflowError):
        return {"ok": False, "error": "Некорректное значение квоты трафика (GB)"}
    if not math.isfinite(gb_val) or gb_val < 0 or gb_val > 1048576:
        return {"ok": False, "error": "Квота трафика (GB) должна быть в пределах от 0 до 1048576"}

    def _parse_int_bound(val: Any, max_v: int, label: str) -> Tuple[Optional[int], str]:
        if isinstance(val, bool) or (isinstance(val, float) and not val.is_integer()):
            return None, f"{label} должен быть целым неотрицательным числом"
        try:
            iv = int(val) if isinstance(val, (int, float)) else int(str(val).strip())
        except (TypeError, ValueError, OverflowError):
            return None, f"{label} должен быть целым числом"
        if iv < 0 or iv > max_v:
            return None, f"{label} должен быть в пределах от 0 до {max_v}"
        return iv, ""

    days_int, err_d = _parse_int_bound(days_valid, 36500, "Срок действия (дней)")
    if days_int is None:
        return {"ok": False, "error": err_d}
    ip_int, err_ip = _parse_int_bound(limit_ip, 10000, "Лимит устройств / IP")
    if ip_int is None:
        return {"ok": False, "error": err_ip}

    total_bytes = int(round(gb_val * (1024 ** 3)))

    mutation = r"""
target_id = sys.argv[1]
total_bytes = int(sys.argv[2])
days_int = int(sys.argv[3])
ip_int = int(sys.argv[4])
after_first = sys.argv[5] == "1"
if days_int > 0:
    expiry_ms = -(days_int * 86400 * 1000) if after_first else int((time.time() + days_int * 86400) * 1000)
else:
    expiry_ms = 0

target_c, in_settings = find_inbound_client_record(cur, inbound_id, settings, target_id)
if target_c is None:
    emit({"ok": False, "error": f"Клиент '{target_id}' не найден"})
else:
    target_c["totalGB"] = total_bytes
    target_c["expiryTime"] = expiry_ms
    target_c["limitIp"] = ip_int
    found_email = str(target_c.get("email") or "")
    stop_xui_for_write()
    if in_settings:
        save_settings()
    if found_email and table_exists(cur, "client_traffics"):
        cur.execute(
            "UPDATE client_traffics SET total = ?, expiry_time = ? WHERE inbound_id = ? AND email = ?",
            (total_bytes, expiry_ms, inbound_id, found_email),
        )
    set_client_v3_limits(cur, inbound_id, target_c)
    conn.commit()
    emit({"ok": True, "email": found_email or target_id, "totalGB": total_bytes, "expiryTime": expiry_ms, "limitIp": ip_int})
"""
    return _run_xui_inbound_mutation(
        profile,
        mutation,
        args=[target, str(total_bytes), str(days_int), str(ip_int), "1" if after_first else "0"],
        timeout=25,
    )


def reset_client_traffic_on_server(profile: ServerProfile, email: str) -> Dict[str, Any]:
    """Обнуляет счётчики трафика (up/down) клиента в таблице client_traffics."""
    target = (email or "").strip()
    if not target:
        return {"ok": False, "error": "Не указан идентификатор клиента"}

    mutation = r"""
target_id = sys.argv[1]
target_c, _ = find_inbound_client_record(cur, inbound_id, settings, target_id)
if target_c is None:
    emit({"ok": False, "error": f"Клиент '{target_id}' не найден"})
else:
    found_email = str(target_c.get("email") or "")
    found_uid = str(target_c.get("id") or "")
    was_disabled = not bool(target_c.get("enable", True))
    if table_exists(cur, "clients"):
        c_cols_rst = {r[1] for r in get_table_info(cur, "clients")}
        v3_id = _v3_find_id(cur, c_cols_rst, found_email, found_uid)
        if v3_id is not None and "enable" in c_cols_rst:
            v3_en_row = cur.execute("SELECT enable FROM clients WHERE id = ? LIMIT 1", (v3_id,)).fetchone()
            if v3_en_row is not None:
                was_disabled = not bool(v3_en_row[0])
    stop_xui_for_write()
    if found_email and table_exists(cur, "client_traffics"):
        tr_en_row = cur.execute(
            "SELECT enable FROM client_traffics WHERE inbound_id = ? AND email = ? LIMIT 1",
            (inbound_id, found_email),
        ).fetchone()
        if tr_en_row is not None and not bool(tr_en_row[0]):
            was_disabled = True
        cur.execute(
            "UPDATE client_traffics SET up = 0, down = 0 WHERE inbound_id = ? AND email = ?",
            (inbound_id, found_email),
        )
    sync_client_v3_tables(cur, inbound_id, target_c, overwrite_existing=False)
    conn.commit()
    emit({"ok": True, "email": found_email or target_id, "up": 0, "down": 0, "was_disabled": was_disabled})
"""
    return _run_xui_inbound_mutation(profile, mutation, args=[target], timeout=25)


def update_reality_settings_on_server(
    profile: ServerProfile,
    fingerprint: Optional[str] = None,
    regenerate_sid: bool = False,
) -> Dict[str, Any]:
    """Обновляет uTLS fingerprint и/или перегенерирует основной shortId для VLESS-REALITY inbound."""
    if fingerprint is not None and not isinstance(fingerprint, str):
        return {"ok": False, "error": "Параметр fingerprint должен быть строкой."}
    clean_fp = (fingerprint or "").strip().lower()
    if clean_fp and clean_fp not in ALLOWED_FINGERPRINTS:
        return {"ok": False, "error": f"Недопустимый fingerprint: {clean_fp}"}
    if not clean_fp and not regenerate_sid:
        return {"ok": False, "error": "Не указаны изменения параметров REALITY"}

    new_sid = secrets.token_hex(4) if regenerate_sid else ""
    mutation = r"""
new_fp = sys.argv[1]
new_sid = sys.argv[2]
if "realitySettings" not in stream or not isinstance(stream.get("realitySettings"), dict):
    emit({"ok": False, "error": "Поле realitySettings отсутствует в stream_settings выбранного inbound"})
else:
    r_set = stream["realitySettings"]
    r_sub = r_set.setdefault("settings", {})
    if new_fp:
        r_sub["fingerprint"] = new_fp
    if new_sid:
        old_sids = [s for s in (r_set.get("shortIds") or []) if s and s != new_sid]
        r_set["shortIds"] = [new_sid] + old_sids[:3]

    save_stream()
    conn.commit()
    emit({
        "ok": True,
        "fp": r_sub.get("fingerprint") or "chrome",
        "sid": (r_set.get("shortIds") or [""])[0],
    })
"""
    return _run_xui_inbound_mutation(profile, mutation, args=[clean_fp, new_sid], timeout=25)


def enable_inbound_sniffing_on_server(profile: ServerProfile) -> Dict[str, Any]:
    """Включает sniffing (http/tls/quic) у VLESS inbound, чтобы доменные правила Xray срабатывали корректно."""
    mutation = r"""
new_sn = {
    "enabled": True,
    "destOverride": ["http", "tls", "quic", "fakedns"],
    "metadataOnly": False,
    "routeOnly": False,
}
save_sniffing(new_sn)
conn.commit()
emit({"ok": True, "sniffing": new_sn})
"""
    return _run_xui_inbound_mutation(profile, mutation, timeout=25)


def set_ru_policy_on_server(profile: ServerProfile, block_ru: bool) -> Dict[str, Any]:
    """Включает или отключает серверную блокировку Рунета (раздельными правилами ИЛИ: домены + geoip:ru) и IPIfNonMatch."""
    mutation = r"""
block_ru = sys.argv[1] == "1"
DEFAULT_TPL = {
    "api": {"services": ["HandlerService", "LoggerService", "StatsService", "RoutingService"], "tag": "api"},
    "inbounds": [{"listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"rewriteAddress": "127.0.0.1"}, "tag": "api"}],
    "log": {"access": "none", "dnsLog": False, "error": "", "loglevel": "warning", "maskAddress": ""},
    "outbounds": [{"protocol": "freedom", "settings": {}, "tag": "direct"}, {"protocol": "blackhole", "settings": {}, "tag": "blocked"}],
    "policy": {"levels": {"0": {"statsUserDownlink": True, "statsUserUplink": True}}, "system": {"statsInboundDownlink": True, "statsInboundUplink": True, "statsOutboundDownlink": False, "statsOutboundUplink": False}},
    "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"inboundTag": ["api"], "outboundTag": "api", "type": "field"}, {"ip": ["geoip:private"], "outboundTag": "blocked", "type": "field"}, {"outboundTag": "blocked", "protocol": ["bittorrent"], "type": "field"}]},
    "stats": {},
}
row = cur.execute("SELECT id, value FROM settings WHERE key='xrayTemplateConfig' ORDER BY id ASC LIMIT 1").fetchone()
tpl = safe_json_loads(row[1], "xrayTemplateConfig") if (row and row[1] and row[1].strip()) else dict(DEFAULT_TPL)
routing = tpl.setdefault("routing", {})
if block_ru and (routing.get("domainStrategy") in (None, "", "AsIs")):
    routing["domainStrategy"] = "IPIfNonMatch"

rules = [r for r in (routing.get("rules") or []) if not is_ru_routing_rule(r)]
if block_ru:
    # Два отдельных правила в Xray (OR) с уникальными ruleTag (Xray v26+ запрещает дубликат ruleTag):
    # сначала суффиксы доменов РФ (ловит и домены за зарубежным CDN вроде dtf.ru), затем geoip:ru
    ru_rules = [
        {
            "type": "field",
            "domain": ["domain:ru", "domain:su", "domain:xn--p1ai"],
            "outboundTag": "blocked",
            "ruleTag": "block russia domains",
        },
        {
            "type": "field",
            "ip": ["geoip:ru"],
            "outboundTag": "blocked",
            "ruleTag": "block russia",
        },
    ]
    idx = 0
    for i, r in enumerate(rules):
        if isinstance(r, dict) and "api" in (r.get("inboundTag") or []):
            idx = i + 1
            break
    for offset, rr in enumerate(ru_rules):
        rules.insert(idx + offset, rr)

routing["rules"] = rules
val_json = json.dumps(tpl, ensure_ascii=False, indent=2)
stop_xui_for_write()
if row:
    cur.execute("UPDATE settings SET value=? WHERE id=?", (val_json, row[0]))
else:
    cur.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (val_json,))
conn.commit()
emit({"ok": True, "ru_policy": "block" if block_ru else "allow", "domain_strategy": routing.get("domainStrategy", "AsIs")})
"""
    py_code = build_xui_mutation_script(mutation, need_inbound=False)
    parsed = _run_vps_json(profile, py_code, args=["1" if block_ru else "0"], timeout=25)
    if parsed.get("ok"):
        profile.ru_policy = parsed["ru_policy"]
        update_existing_server_fields(profile.id, expected_ip=profile.vps_ip, ru_policy=parsed["ru_policy"])
    return parsed


def set_ads_policy_on_server(profile: ServerProfile, block_ads: bool) -> Dict[str, Any]:
    """Включает или отключает серверную блокировку рекламы (geosite:category-ads-all -> blocked) в Xray."""
    mutation = r"""
block_ads = sys.argv[1] == "1"
DEFAULT_TPL = {
    "api": {"services": ["HandlerService", "LoggerService", "StatsService", "RoutingService"], "tag": "api"},
    "inbounds": [{"listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"rewriteAddress": "127.0.0.1"}, "tag": "api"}],
    "log": {"access": "none", "dnsLog": False, "error": "", "loglevel": "warning", "maskAddress": ""},
    "outbounds": [{"protocol": "freedom", "settings": {}, "tag": "direct"}, {"protocol": "blackhole", "settings": {}, "tag": "blocked"}],
    "policy": {"levels": {"0": {"statsUserDownlink": True, "statsUserUplink": True}}, "system": {"statsInboundDownlink": True, "statsInboundUplink": True, "statsOutboundDownlink": False, "statsOutboundUplink": False}},
    "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"inboundTag": ["api"], "outboundTag": "api", "type": "field"}, {"ip": ["geoip:private"], "outboundTag": "blocked", "type": "field"}, {"outboundTag": "blocked", "protocol": ["bittorrent"], "type": "field"}]},
    "stats": {},
}
row = cur.execute("SELECT id, value FROM settings WHERE key='xrayTemplateConfig' ORDER BY id ASC LIMIT 1").fetchone()
tpl = safe_json_loads(row[1], "xrayTemplateConfig") if (row and row[1] and row[1].strip()) else dict(DEFAULT_TPL)
routing = tpl.setdefault("routing", {})
rules = [r for r in (routing.get("rules") or []) if not is_ads_routing_rule(r)]
if block_ads:
    ads_rule = {
        "type": "field",
        "domain": ["geosite:category-ads-all"],
        "outboundTag": "blocked",
        "ruleTag": "block ads",
    }
    idx = 0
    for i, r in enumerate(rules):
        if isinstance(r, dict) and ("api" in (r.get("inboundTag") or []) or is_ru_routing_rule(r)):
            idx = i + 1
    rules.insert(idx, ads_rule)

routing["rules"] = rules
val_json = json.dumps(tpl, ensure_ascii=False, indent=2)
stop_xui_for_write()
if row:
    cur.execute("UPDATE settings SET value=? WHERE id=?", (val_json, row[0]))
else:
    cur.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (val_json,))
conn.commit()
emit({"ok": True, "ads_policy": "block" if block_ads else "allow"})
"""
    py_code = build_xui_mutation_script(mutation, need_inbound=False)
    parsed = _run_vps_json(profile, py_code, args=["1" if block_ads else "0"], timeout=25)
    if parsed.get("ok"):
        profile.ads_policy = parsed["ads_policy"]
        update_existing_server_fields(profile.id, expected_ip=profile.vps_ip, ads_policy=parsed["ads_policy"])
    return parsed


def restart_xui_on_server(profile: ServerProfile) -> Dict[str, Any]:
    """Перезапускает службу x-ui на VPS и проверяет активность и x-ui, и xray."""
    py_code = REMOTE_XUI_COMMON_PY + r"""
subprocess.run(["systemctl", "restart", "x-ui"], check=False)
time.sleep(0.8)
xui_st = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip()
xray_ok = is_xray_running()
ok = (xui_st == "active" and xray_ok)
err = ""
if xui_st != "active":
    err = f"После перезапуска статус x-ui: {xui_st or 'unknown'}"
elif not xray_ok:
    err = "Служба x-ui активна, но процесс xray не запущен (проверьте конфигурацию и журнал)."
out = {"ok": ok, "xui_status": xui_st, "xray_active": xray_ok}
if err:
    out["error"] = err
print(json.dumps(out, ensure_ascii=False))
"""
    res = _run_vps_json(profile, py_code, timeout=25)
    if res.get("ok"):
        res["message"] = "Служба x-ui и процесс xray перезапущены и активны."
    elif "error" not in res:
        res["error"] = f"После перезапуска статус x-ui: {res.get('xui_status', 'unknown')}"
    return res


def fetch_server_logs(profile: ServerProfile, lines: int = 80) -> Dict[str, Any]:
    """Забирает последние строки системного журнала x-ui и логов Xray."""
    line_count = max(10, min(300, int(lines or 80)))
    py_code = r"""
import json, os, subprocess, sys

n = int(sys.argv[1])
jr = subprocess.run(
    ["journalctl", "-u", "x-ui", "-n", str(n), "--no-pager"],
    capture_output=True, text=True, errors="ignore"
)
j_out = jr.stdout or ""
j_err = (jr.stderr or "").strip()
if jr.returncode != 0 and j_err:
    j_out = (j_out + f"\n[journalctl stderr]: {j_err}").strip()

xray_err = ""
for cand in ("/usr/local/x-ui/error.log", "/var/log/x-ui/error.log", "/var/log/xray/error.log"):
    if os.path.exists(cand) and os.path.getsize(cand) > 0:
        try:
            with open(cand, "r", encoding="utf-8", errors="ignore") as f:
                xray_err = "".join(f.readlines()[-min(n, 60):])
            break
        except Exception:
            pass

if jr.returncode != 0 and not j_out and not xray_err:
    print(json.dumps({"ok": False, "error": j_err or f"journalctl завершился с кодом {jr.returncode}", "journal": j_out, "xray_error_log": xray_err}, ensure_ascii=False))
else:
    print(json.dumps({"ok": True, "journal": j_out, "xray_error_log": xray_err, "journal_error": j_err}, ensure_ascii=False))
"""
    return _run_vps_json(profile, py_code, args=[str(line_count)], timeout=20)


def switch_donor_for_server(
    profile: ServerProfile,
    new_donor: str,
    force: bool = False,
    check_from_vps: bool = False,
) -> Dict[str, Any]:
    """Переключает SNI-донора на выбранном сервере с полной pre-flight проверкой."""
    try:
        clean_donor = validate_active_donor(new_donor, default="")
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    if not clean_donor:
        return {"ok": False, "error": "Укажите корректный домен"}

    if not force:
        if is_ru_zone_domain(clean_donor):
            return {
                "ok": False,
                "error": (
                    "Домен российской зоны (.ru / .su / .рф) не подходит для маскировки зарубежного VPS "
                    "(риск детекта ТСПУ из-за несоответствия SNI/GeoIP и сбоя fallback). "
                    "Выберите зарубежный домен или используйте принудительный режим."
                ),
            }
        if check_from_vps:
            vps_scan = scan_domains_from_vps(profile, [clean_donor], timeout=3.5)
            if not vps_scan.get("ok") or not vps_scan.get("results"):
                return {
                    "ok": False,
                    "needs_key": bool(vps_scan.get("needs_key", False)),
                    "host_key_mismatch": bool(vps_scan.get("host_key_mismatch", False)),
                    "error": vps_scan.get("error") or "Не удалось выполнить pre-flight проверку донора с VPS.",
                }
            valid_fields = set(DonorScanResult.__dataclass_fields__.keys())
            first_item = vps_scan["results"][0]
            scan_res = DonorScanResult(**{k: v for k, v in first_item.items() if k in valid_fields})
        else:
            scan_res = RealityScanner(timeout=3.5).check_single_domain(clean_donor)
        ok_cand, err_cand = evaluate_donor_scan(scan_res, clean_donor)
        if not ok_cand:
            return {"ok": False, "error": err_cand}

    eff_key = _resolve_effective_ssh_key(profile)
    cfg = RadarConfig(load_local=False)
    cfg.vps_ip = profile.vps_ip
    cfg.vps_port = int(profile.vps_port)
    cfg.ssh_port = int(profile.ssh_port)
    cfg.ssh_user = profile.ssh_user
    cfg.ssh_key = eff_key
    cfg.active_donor = profile.active_donor

    ok, msg, creds = apply_donor_on_server(cfg, clean_donor)
    if not ok:
        is_host_key = "Ключ хоста SSH" in msg or "Host key verification failed" in msg
        return {
            "ok": False,
            "needs_key": (not is_host_key) and ("Отказано в доступе" in msg),
            "host_key_mismatch": is_host_key,
            "error": msg,
        }

    profile.active_donor = clean_donor
    update_existing_server_fields(profile.id, expected_ip=profile.vps_ip, active_donor=clean_donor)

    vless = _build_vless_uri(
        uid=creds["uuid"],
        host_ip=profile.vps_ip,
        port=int(creds["port"]),
        pbk=creds["publicKey"],
        fp=creds.get("fingerprint", "chrome"),
        sni=clean_donor,
        sid=creds["shortId"],
        flow=creds.get("flow", "xtls-rprx-vision"),
        remark=creds.get("remark", "Reality"),
        email=creds.get("email", "user"),
    )
    return {
        "ok": True,
        "message": msg,
        "sni": clean_donor,
        "vless": vless,
        "qr_svg": make_qr_svg(vless),
    }


def scan_domains_from_vps(profile: ServerProfile, domains: List[str], timeout: float = 3.5) -> Dict[str, Any]:
    """Сканирует список SNI-доноров напрямую с активного VPS по SSH, переиспользуя код RealityScanner."""
    clean_domains = [str(d).strip() for d in (domains or []) if str(d or "").strip()][:50]
    if not clean_domains:
        return {"ok": False, "error": "Список доменов для сканирования пуст."}

    eff_timeout = max(1.0, min(10.0, float(timeout or 3.5)))
    scanner_src = (Path(__file__).resolve().parent / "scanner.py").read_text(encoding="utf-8").replace(
        "from control_center.config import KNOWN_CDN_HEADERS",
        f"KNOWN_CDN_HEADERS = {KNOWN_CDN_HEADERS!r}",
        1,
    )
    py_code = (
        scanner_src
        + "\nfrom dataclasses import asdict\nimport json, sys\n"
        + "_res = RealityScanner(timeout=float(sys.argv[2]), max_workers=10).scan_domain_list(json.loads(sys.argv[1]))\n"
        + "for _r in _res:\n    _r.scan_source = 'vps'\n"
        + "print(json.dumps({'ok': True, 'items': [asdict(_r) for _r in _res]}, ensure_ascii=False))\n"
    )
    ssh_timeout = max(25, min(65, int(len(clean_domains) * 2 + 15)))
    raw = _run_vps_json(profile, py_code, args=[json.dumps(clean_domains), str(eff_timeout)], timeout=ssh_timeout)
    if not raw.get("ok"):
        return raw

    scanner = RealityScanner(timeout=eff_timeout)
    valid_fields = set(DonorScanResult.__dataclass_fields__.keys())
    results: List[DonorScanResult] = []
    for item in (raw.get("items") or []):
        if not isinstance(item, dict):
            continue
        dom = str(item.get("domain") or "").strip()
        r = DonorScanResult(**{k: v for k, v in item.items() if k in valid_fields})
        r.domain = dom
        r.is_ru_domain = bool(item.get("is_ru_domain")) or is_ru_zone_domain(dom)
        r.scan_source = "vps"
        if "headers_block" in item or (r.grade == "FAIL" and (r.is_accessible or r.is_ru_domain)):
            h_blk = str(item.get("headers_block") or "")
            if h_blk and not r.is_cdn:
                r.is_cdn, r.cdn_provider = scanner._detect_cdn_from_headers(h_blk.lower())
            if r.is_accessible and not r.error_message:
                scanner._calculate_score(r)
            elif r.is_ru_domain:
                r.score, r.grade = 0, "UNUSABLE"
                r.verdict = "Непригоден для зарубежного REALITY (домен зоны РФ: риск детекта ТСПУ и сбоя fallback)"
        results.append(r)

    results.sort(key=lambda x: (-x.score, x.total_rtt_ms if x.total_rtt_ms > 0 else 999999.0))
    return {"ok": True, "source": "vps", "vps_ip": profile.vps_ip, "count": len(results), "results": [asdict(r) for r in results]}


def _remove_remote_tmp(profile: ServerProfile, remote_path: str) -> None:
    try:
        subprocess.run(
            _ssh_base_args(profile, batch=True, timeout_sec=5) + [f"rm -f {shlex.quote(str(remote_path))}"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
        )
    except Exception:
        pass


def _match_backup_prefix(folder_name: str, host: str) -> Optional[str]:
    for pref in (f"{_safe_backup_slug(host)}_", f"{host.replace('.', '_')}_"):
        if folder_name.startswith(pref):
            return pref
    return None


def backup_server_db(profile: ServerProfile, backups_root: Path) -> Dict[str, Any]:
    """Создаёт консистентный снимок x-ui.db через sqlite3.backup() (включая WAL), скачивает его и чистит /tmp."""
    host, user, _ = _validated_profile_target(profile)
    now = datetime.datetime.now()
    stamp = now.strftime("%Y%m%d_%H%M%S") + f"_{now.microsecond // 1000:03d}"
    dest_dir = backups_root / f"{_safe_backup_slug(host)}_{stamp}"
    dest_dir.mkdir(parents=True, exist_ok=True)

    # Формируем консистентный снимок на VPS, чтобы захватить незакоммиченные WAL-страницы
    snapshot_script = r"""
import json, os, sqlite3, tempfile
src_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(src_path):
    print(json.dumps({"ok": False, "error": "База /etc/x-ui/x-ui.db не найдена"}))
else:
    fd, tmp_path = tempfile.mkstemp(prefix="rcc_bkp_", suffix=".db", dir="/tmp")
    os.close(fd)
    os.chmod(tmp_path, 0o600)
    src = None
    dst = None
    ok_bkp = False
    err_msg = ""
    try:
        src = sqlite3.connect(src_path, timeout=10.0)
        dst = sqlite3.connect(tmp_path)
        src.backup(dst)
        dst.commit()
        ok_bkp = True
    except Exception as e:
        err_msg = str(e)
    finally:
        if dst is not None:
            try:
                dst.close()
            except Exception:
                pass
        if src is not None:
            try:
                src.close()
            except Exception:
                pass
        if not ok_bkp and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    if ok_bkp:
        print(json.dumps({"ok": True, "tmp_path": tmp_path}))
    else:
        print(json.dumps({"ok": False, "error": f"Ошибка создания консистентного снимка SQLite: {err_msg}"}))
"""
    snap_res = _run_vps_json(profile, snapshot_script, timeout=25)
    if not snap_res.get("ok") or not snap_res.get("tmp_path"):
        shutil.rmtree(dest_dir, ignore_errors=True)
        return {
            "ok": False,
            "needs_key": bool(snap_res.get("needs_key", False)),
            "error": snap_res.get("error") or "Сбой создания консистентного снимка x-ui.db на VPS (бэкап прерван).",
        }
    remote_db_path = str(snap_res["tmp_path"])

    scp_cmd = _scp_base_args(profile)
    db_target = str(dest_dir / "x-ui.db")
    try:
        res_db = subprocess.run(
            scp_cmd + [_scp_remote_target(user, host, remote_db_path), db_target],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except Exception as e:
        shutil.rmtree(dest_dir, ignore_errors=True)
        return {"ok": False, "needs_key": False, "error": f"Ошибка запуска SCP: {e}"}
    finally:
        if snap_res.get("ok") and snap_res.get("tmp_path"):
            _remove_remote_tmp(profile, str(snap_res["tmp_path"]))

    if res_db.returncode != 0:
        shutil.rmtree(dest_dir, ignore_errors=True)
        err = (res_db.stderr or "").strip()
        needs_key = "Permission denied" in err
        return {
            "ok": False,
            "needs_key": needs_key,
            "error": "Нужен SSH-ключ для скачивания бэкапа." if needs_key else (err or "Ошибка SCP"),
        }

    try:
        subprocess.run(
            scp_cmd + [_scp_remote_target(user, host, "/root/reality-forge-credentials.txt"), str(dest_dir / "reality-forge-credentials.txt")],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except Exception:
        pass

    size_kb = round(os.path.getsize(db_target) / 1024.0, 1)
    return {
        "ok": True,
        "folder": dest_dir.name,
        "path": str(dest_dir),
        "size_kb": size_kb,
    }


def list_server_backups(profile: ServerProfile, backups_root: Path) -> List[Dict[str, Any]]:
    """Возвращает список локальных бэкапов x-ui.db для указанного сервера (новые первыми)."""
    if not backups_root.exists():
        return []
    items: List[Dict[str, Any]] = []
    for entry in sorted(backups_root.iterdir(), key=lambda p: p.name, reverse=True):
        if not entry.is_dir():
            continue
        matched_prefix = _match_backup_prefix(entry.name, profile.vps_ip)
        if not matched_prefix:
            continue
        db_file = entry / "x-ui.db"
        if not db_file.is_file():
            continue
        stamp_part = entry.name[len(matched_prefix):]
        items.append({
            "folder": entry.name,
            "rel_db_path": f"{entry.name}/x-ui.db",
            "created_at": stamp_part.replace("_", " "),
            "size_kb": round(db_file.stat().st_size / 1024.0, 1),
            "has_creds": (entry / "reality-forge-credentials.txt").is_file(),
        })
    return items


def _verify_sqlite_xui_file(db_path: Path) -> Tuple[bool, str]:
    """Локально проверяет целостность SQLite-файла (PRAGMA integrity_check) и наличие таблицы inbounds."""
    conn = None
    try:
        conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
        row = conn.execute("PRAGMA integrity_check").fetchone()
        if not row or str(row[0]).lower() != "ok":
            return False, f"Повреждённая SQLite БД ({row[0] if row else 'no result'})"
        has_inbounds = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='inbounds'").fetchone()
        if not has_inbounds:
            return False, "В файле бэкапа отсутствует таблица inbounds (не похоже на базу 3x-ui)"
        return True, ""
    except Exception as e:
        return False, f"Файл не является корректной базой SQLite: {e}"
    finally:
        if conn is not None:
            conn.close()


def restore_server_db(profile: ServerProfile, backup_folder: str, backups_root: Path) -> Dict[str, Any]:
    """Безопасно проверяет, восстанавливает x-ui.db на VPS из бэкапа, выставляет 0600 и проверяет x-ui/xray."""
    host, user, _ = _validated_profile_target(profile)
    clean_folder = (backup_folder or "").strip()
    if not clean_folder or "/" in clean_folder or "\\" in clean_folder:
        return {"ok": False, "status_code": 400, "error": "Недопустимое имя папки бэкапа"}

    if not _match_backup_prefix(clean_folder, host):
        return {
            "ok": False,
            "status_code": 403,
            "error": "Выбранный бэкап принадлежит другому серверу и не может быть откатан на этот VPS.",
        }

    try:
        base = backups_root.resolve()
        db_file = (base / clean_folder / "x-ui.db").resolve()
        db_file.relative_to(base)
        if db_file.parent.parent != base:
            return {"ok": False, "status_code": 400, "error": "Недопустимый путь бэкапа"}
    except Exception:
        return {"ok": False, "status_code": 400, "error": "Недопустимый путь бэкапа"}

    if not db_file.is_file():
        return {"ok": False, "status_code": 404, "error": "Файл x-ui.db в выбранном бэкапе не найден"}

    ok_local, err_local = _verify_sqlite_xui_file(db_file)
    if not ok_local:
        return {"ok": False, "status_code": 400, "error": f"Проверка целостности бэкапа не пройдена: {err_local}"}

    remote_tmp = f"/tmp/x-ui.restore.{secrets.token_hex(6)}.db"
    scp_cmd = _scp_base_args(profile)

    try:
        res_up = subprocess.run(
            scp_cmd + [str(db_file), _scp_remote_target(user, host, remote_tmp)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=35,
        )
    except subprocess.TimeoutExpired:
        _remove_remote_tmp(profile, remote_tmp)
        return {"ok": False, "needs_key": False, "error": "Таймаут загрузки файла бэкапа на VPS (SCP)."}
    except Exception as e:
        _remove_remote_tmp(profile, remote_tmp)
        return {"ok": False, "needs_key": False, "error": f"Ошибка запуска SCP при восстановлении: {e}"}

    if res_up.returncode != 0:
        _remove_remote_tmp(profile, remote_tmp)
        err = (res_up.stderr or "").strip()
        is_host_key = "Host key verification failed" in err or "REMOTE HOST IDENTIFICATION HAS CHANGED" in err
        needs_key = (not is_host_key) and ("Permission denied" in err)
        return {"ok": False, "needs_key": needs_key, "host_key_mismatch": is_host_key, "error": err or "Ошибка загрузки файла на VPS"}

    py_code = REMOTE_XUI_COMMON_PY + r"""
src = sys.argv[1]
dst = "/etc/x-ui/x-ui.db"
if not os.path.exists(src):
    print(json.dumps({"ok": False, "error": "Временный файл восстановления не найден"}))
    sys.exit(0)

# Проверяем целостность SQLite на VPS ДО остановки службы x-ui
chk_conn = None
try:
    chk_conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    chk_row = chk_conn.execute("PRAGMA integrity_check").fetchone()
    if not chk_row or str(chk_row[0]).lower() != "ok":
        raise ValueError(f"integrity_check={chk_row[0] if chk_row else 'fail'}")
    if not chk_conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='inbounds'").fetchone():
        raise ValueError("Отсутствует таблица inbounds")
except Exception as chk_err:
    try:
        os.remove(src)
    except OSError:
        pass
    print(json.dumps({"ok": False, "error": f"Загруженный бэкап повреждён ({chk_err}). Служба x-ui не останавливалась."}, ensure_ascii=False))
    sys.exit(0)
finally:
    if chk_conn is not None:
        try:
            chk_conn.close()
        except Exception:
            pass

out_payload = None
_xui_stopped = False
try:
    ok_stop, stop_err = stop_xui_and_verify()
    if not ok_stop:
        out_payload = {"ok": False, "error": f"Не удалось остановить службу x-ui перед откатом: {stop_err}"}
    else:
        _xui_stopped = True
        if os.path.exists(dst):
            pre_path = dst + ".pre-restore"
            snap_ok = False
            try:
                if os.path.exists(pre_path):
                    os.remove(pre_path)
                s_conn = sqlite3.connect(dst, timeout=5.0)
                d_conn = sqlite3.connect(pre_path)
                try:
                    s_conn.backup(d_conn)
                    d_conn.commit()
                    snap_ok = True
                finally:
                    d_conn.close()
                    s_conn.close()
            except Exception:
                snap_ok = False
            if not snap_ok:
                shutil.copy2(dst, pre_path)
            os.chmod(pre_path, 0o600)
        for sidecar in (dst + "-wal", dst + "-shm"):
            if os.path.exists(sidecar):
                try:
                    os.remove(sidecar)
                except OSError:
                    pass
        shutil.move(src, dst)
        os.chmod(dst, 0o600)
except Exception as e:
    out_payload = {"ok": False, "error": f"Ошибка замены x-ui.db: {e}"}
finally:
    if os.path.exists(src):
        try:
            os.remove(src)
        except OSError:
            pass
    if _xui_stopped:
        xui_act, xray_ok, err_txt = start_xui_and_verify()
        if out_payload is None:
            if not xui_act:
                out_payload = {"ok": False, "xui_status": "inactive", "xray_active": xray_ok, "error": f"Служба x-ui не запустилась после отката: {err_txt}"}
            elif not xray_ok:
                out_payload = {"ok": False, "xui_status": "active", "xray_active": False, "error": "Служба x-ui запущена после отката, но процесс xray не стартовал."}
            else:
                out_payload = {"ok": True, "xui_status": "active", "xray_active": True, "message": "База x-ui.db проверена, восстановлена и панель перезапущена."}
print(json.dumps(out_payload, ensure_ascii=False))
"""
    return _run_vps_json(profile, py_code, args=[remote_tmp], timeout=35)


def probe_servers_tcp(servers: List[ServerProfile], timeout: float = 2.0) -> Dict[str, Dict[str, Any]]:
    """Быстрая многопоточная TCP-проверка всех серверов из сайдбара."""
    results: Dict[str, Dict[str, Any]] = {}
    if not servers:
        return results

    def _probe_one(srv: ServerProfile) -> Tuple[str, Dict[str, Any]]:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((srv.vps_ip, int(srv.vps_port)), timeout=timeout):
                ms = round((time.perf_counter() - t0) * 1000.0, 1)
                return srv.id, {"ok": True, "rtt_ms": ms}
        except Exception:
            return srv.id, {"ok": False, "rtt_ms": 0.0}

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(servers))) as ex:
        for sid, res in ex.map(_probe_one, servers):
            results[sid] = res
    return results
