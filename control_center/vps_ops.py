"""
Серверные SSH/SCP операции для веб-панели Reality Control Center.
Позволяет импортировать реквизиты и телеметрию VPS, управлять клиентами и лимитами,
менять SNI и параметры REALITY, переключать block russia, читать логи,
создавать и восстанавливать бэкапы x-ui.db, а также генерировать SVG/PNG QR-коды.
"""

import base64
import datetime
import io
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse

import qrcode
import qrcode.image.svg

from control_center.config import RadarConfig, ServerProfile, upsert_server
from control_center.scanner import RealityScanner
from control_center.switcher import apply_donor_on_server

ALLOWED_FINGERPRINTS = ("chrome", "firefox", "safari", "ios", "android", "edge", "random", "360", "qq")


def make_qr_svg(data: str) -> str:
    """Генерирует контрастный локальный SVG QR-код в виде строки."""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    svg = buf.getvalue().decode("utf-8")
    return svg.replace('fill="#000000"', 'fill="#0f172a"')


def make_qr_png_bytes(data: str) -> bytes:
    """Генерирует чёткий PNG QR-код на белом фоне для отправки в Telegram и мессенджеры."""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=3,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _is_passwordless_key(priv_path: Path) -> bool:
    """Проверяет, что приватный SSH-ключ расшифровывается пустой парольной фразой (для BatchMode)."""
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
    """Возвращает путь к беспарольному ключу из профиля или локального ~/.ssh, ничего не создавая."""
    if profile.ssh_key and os.path.exists(profile.ssh_key) and _is_passwordless_key(Path(profile.ssh_key)):
        return profile.ssh_key
    ssh_dir = Path.home() / ".ssh"
    for name in ("id_ed25519_radar", "id_ed25519", "id_rsa"):
        priv = ssh_dir / name
        if priv.exists() and Path(f"{priv}.pub").exists() and _is_passwordless_key(priv):
            return str(priv)
    return profile.ssh_key if (profile.ssh_key and os.path.exists(profile.ssh_key)) else None


def _ssh_base_args(profile: ServerProfile, batch: bool = True, timeout_sec: int = 8) -> List[str]:
    args = [
        "ssh",
        "-o", f"ConnectTimeout={timeout_sec}",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(profile.ssh_port),
    ]
    if batch:
        args.extend(["-o", "BatchMode=yes"])
    eff_key = _resolve_effective_ssh_key(profile)
    if eff_key:
        args.extend(["-i", eff_key, "-o", "IdentitiesOnly=yes"])
    args.append(f"{profile.ssh_user}@{profile.vps_ip}")
    return args


def _scp_base_args(profile: ServerProfile, timeout_sec: int = 8) -> List[str]:
    args = [
        "scp",
        "-o", f"ConnectTimeout={timeout_sec}",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "BatchMode=yes",
        "-P", str(profile.ssh_port),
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
    """Запускает Python-скрипт на удалённом VPS в беспарольном BatchMode."""
    arg_str = " ".join(shlex.quote(str(a)) for a in (args or []))
    remote_cmd = f"python3 - {arg_str} << 'RF_PYEOF'\n{py_code}\nRF_PYEOF"
    cmd = _ssh_base_args(profile, batch=True) + [remote_cmd]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "needs_key": False, "error": "Таймаут SSH-соединения с сервером."}
    except Exception as e:
        return {"ok": False, "needs_key": False, "error": f"Ошибка запуска SSH: {e}"}

    stdout = (res.stdout or "").strip()
    stderr = (res.stderr or "").strip()

    if res.returncode != 0:
        auth_fail = any(
            marker in (stderr + stdout)
            for marker in ("Permission denied", "Authentication failed", "Host key verification failed")
        )
        if auth_fail:
            detail = (stderr or stdout).splitlines()[-1] if (stderr or stdout) else "Permission denied"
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
    """Выполняет удалённый Python-скрипт и декодирует последний JSON-ответ из stdout."""
    res = run_ssh_python(profile, py_code, args=args, timeout=timeout)
    if not res["ok"]:
        return res
    raw_out = (res["stdout"] or "").strip()
    try:
        # Берём последнюю строку на случай, если внешняя утилита что-то вывела до print(json...)
        last_line = raw_out.splitlines()[-1] if raw_out else ""
        return json.loads(last_line)
    except Exception as e:
        return {"ok": False, "needs_key": False, "error": f"Ошибка ответа VPS: {e}"}


def ensure_local_ssh_key(preferred_path: Optional[str] = None) -> Tuple[str, str]:
    """Возвращает беспарольный (private_key_path, public_key_text); при отсутствии или наличии passphrase создаёт ~/.ssh/id_ed25519_radar."""
    ssh_dir = Path.home() / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)

    candidates = []
    if preferred_path:
        candidates.append(Path(preferred_path))
    candidates.extend([ssh_dir / "id_ed25519_radar", ssh_dir / "id_ed25519", ssh_dir / "id_rsa"])

    for priv in candidates:
        pub = Path(f"{priv}.pub")
        if priv.exists() and pub.exists() and _is_passwordless_key(priv):
            return str(priv), pub.read_text(encoding="utf-8").strip()

    target_name = "id_ed25519_radar" if (ssh_dir / "id_ed25519").exists() else "id_ed25519"
    priv = ssh_dir / target_name
    pub = ssh_dir / f"{target_name}.pub"
    if not priv.exists() or not _is_passwordless_key(priv):
        if priv.exists():
            priv = ssh_dir / "id_ed25519_radar"
            pub = ssh_dir / "id_ed25519_radar.pub"
        if not priv.exists():
            subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "reality-radar-gui", "-f", str(priv)],
                check=True,
                capture_output=True,
                text=True,
            )
    return str(priv), pub.read_text(encoding="utf-8").strip()


def check_ssh_key_auth(profile: ServerProfile) -> Dict[str, Any]:
    """Проверяет, работает ли беспарольный вход по SSH-ключу на VPS."""
    priv_path, pub_text = ensure_local_ssh_key(profile.ssh_key)
    probe_profile = ServerProfile.from_dict({**profile.__dict__, "ssh_key": priv_path})
    res = run_ssh_python(probe_profile, "print('SSH_OK')", timeout=10)
    if res["ok"] and "SSH_OK" in res["stdout"]:
        if profile.ssh_key != priv_path:
            profile.ssh_key = priv_path
            upsert_server(profile, set_active=False)
        return {"ok": True, "ssh_key": priv_path, "pub_key": pub_text}
    return {
        "ok": False,
        "needs_key": bool(res.get("needs_key", False)),
        "ssh_key": priv_path,
        "pub_key": pub_text,
        "install_cmd": (
            f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            f"grep -qxF '{pub_text}' ~/.ssh/authorized_keys 2>/dev/null || "
            f"echo '{pub_text}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
        ),
        "error": res.get("error", ""),
    }


def launch_ssh_key_install(profile: ServerProfile) -> Dict[str, Any]:
    """Открывает на Windows аккуратное окно SSH, чтобы 1 раз ввести пароль и прописать ключ."""
    priv_path, pub_text = ensure_local_ssh_key(profile.ssh_key)
    remote_install = (
        f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
        f"(grep -qxF '{pub_text}' ~/.ssh/authorized_keys 2>/dev/null || "
        f"echo '{pub_text}' >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys && "
        f"echo === SSH_KEY_INSTALLED_OK ==="
    )
    if os.name == "nt":
        b64_cmd = base64.b64encode(remote_install.encode("utf-8")).decode("ascii")
        safe_remote = f"echo {b64_cmd} | base64 -d | sh"
        cmd_args = [
            "cmd", "/c",
            "title", f"Привязка SSH-ключа к {profile.vps_ip}", "&&",
            "echo", f"Введите пароль root от {profile.vps_ip} один раз — ключ пропишется автоматически", "&&",
            "ssh", "-p", str(profile.ssh_port),
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            f"{profile.ssh_user}@{profile.vps_ip}",
            safe_remote,
            "&", "if", "errorlevel", "1", "(", "pause", ")",
            "else", "(", "echo", "Готово! Нажмите любую клавишу и вернитесь в браузер.", "&", "pause", ">", "nul", ")",
        ]
        subprocess.Popen(cmd_args, creationflags=subprocess.CREATE_NEW_CONSOLE)
        return {
            "ok": True,
            "started": True,
            "ssh_key": priv_path,
            "message": f"Открыто окно для однократного ввода пароля к {profile.vps_ip}.",
        }
    return {
        "ok": False,
        "started": False,
        "message": "Авто-окно поддерживается только в Windows. Используйте ssh-copy-id вручную.",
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
    tag = urllib.parse.quote(f"{remark or 'Reality'}-{email}")
    return (
        f"vless://{uid}@{host_ip}:{port}"
        f"?type=tcp&security=reality&pbk={pbk}&fp={fp or 'chrome'}"
        f"&sni={sni}&sid={sid}&spx=%2F&flow={flow or 'xtls-rprx-vision'}#{tag}"
    )


def import_server_state(profile: ServerProfile) -> Dict[str, Any]:
    """
    Читает состояние и телеметрию с VPS: /root/reality-forge-credentials.txt + /etc/x-ui/x-ui.db
    (клиенты с лимитами/сроком и трафиком, активный SNI, политика block russia, порт/путь панели, CPU/RAM/Диск).
    """
    py_code = r"""
import json, os, re, sqlite3, subprocess, time, urllib.parse

out = {
    "creds": {},
    "panel_port": None,
    "panel_path": None,
    "ru_policy": "unknown",
    "inbound": None,
    "clients": [],
    "telemetry": {},
}

# Телеметрия VPS (CPU, RAM, диск, службы, активные подключения)
tel = {"cpu_pct": 0.0, "ram_used_mb": 0, "ram_total_mb": 0, "ram_pct": 0.0, "disk_used_gb": 0.0, "disk_total_gb": 0.0, "disk_pct": 0.0, "uptime_str": "", "xui_active": False, "xray_active": False, "xray_version": "", "active_conns": 0}
try:
    def _read_cpu():
        with open("/proc/stat", "r") as f:
            parts = f.readline().split()[1:8]
        vals = [int(x) for x in parts]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        return idle, total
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
    used_b = max(0, total_b - (st.f_bfree * st.f_frsize))
    if total_b > 0:
        tel["disk_total_gb"] = round(total_b / (1024 ** 3), 1)
        tel["disk_used_gb"] = round(used_b / (1024 ** 3), 1)
        tel["disk_pct"] = round(used_b / total_b * 100.0, 1)
except Exception:
    pass

try:
    up_sec = int(float(open("/proc/uptime").read().split()[0]))
    days, rem = divmod(up_sec, 86400)
    hrs, rem = divmod(rem, 3600)
    mins = rem // 60
    tel["uptime_str"] = f"{days}д {hrs}ч {mins}м" if days else f"{hrs}ч {mins}м"
except Exception:
    pass

try:
    xui_st = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip()
    tel["xui_active"] = (xui_st == "active")
    xr_pg = subprocess.run(["pgrep", "-f", "xray"], capture_output=True, text=True)
    tel["xray_active"] = (xr_pg.returncode == 0)
    xb = "/usr/local/x-ui/bin/xray-linux-amd64"
    if os.path.exists(xb):
        vo = subprocess.run([xb, "version"], capture_output=True, text=True).stdout.splitlines()
        if vo:
            tel["xray_version"] = vo[0].strip()
except Exception:
    pass

creds_path = "/root/reality-forge-credentials.txt"
if os.path.exists(creds_path):
    txt = open(creds_path, encoding="utf-8", errors="ignore").read()
    m_port = re.search(r"Локальный порт:\s*(\d+)", txt)
    m_path = re.search(r"Секретный URL-путь:\s*(\S+)", txt)
    m_user = re.search(r"Логин:\s*(\S+)", txt)
    m_pass = re.search(r"Пароль:\s*(\S+)", txt)
    if m_port: out["creds"]["panel_local_port"] = int(m_port.group(1))
    if m_path: out["creds"]["panel_path"] = m_path.group(1)
    if m_user: out["creds"]["panel_username"] = m_user.group(1)
    if m_pass: out["creds"]["panel_password"] = m_pass.group(1)

db_path = "/etc/x-ui/x-ui.db"
if os.path.exists(db_path):
    conn = sqlite3.connect(db_path)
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

    xtpl = get_setting("xrayTemplateConfig")
    if xtpl:
        try:
            rules = (json.loads(xtpl).get("routing") or {}).get("rules") or []
            has_block_ru = any(
                isinstance(r, dict) and (r.get("ruleTag") == "block russia" or (r.get("outboundTag") == "blocked" and "geoip:ru" in (r.get("ip") or [])))
                for r in rules
            )
            out["ru_policy"] = "block" if has_block_ru else "allow"
        except Exception:
            pass

    row = cur.execute(
        "SELECT id, remark, port, enable, settings, stream_settings FROM inbounds "
        "WHERE protocol='vless' ORDER BY CASE WHEN port=443 THEN 0 ELSE 1 END, enable DESC, id ASC LIMIT 1"
    ).fetchone()
    if row:
        inb_id, remark, port, enable, s_raw, st_raw = row
        settings = json.loads(s_raw)
        stream = json.loads(st_raw)
        r_set = stream.get("realitySettings") or {}
        r_sub = r_set.get("settings") or {}
        sni = (r_set.get("serverNames") or [""])[0] or (r_set.get("dest", "").split(":")[0])
        sid = (r_set.get("shortIds") or [""])[0]
        fp = r_sub.get("fingerprint") or "chrome"
        pbk = r_sub.get("publicKey") or ""
        if not pbk and r_set.get("privateKey"):
            xb = "/usr/local/x-ui/bin/xray-linux-amd64"
            if os.path.exists(xb):
                try:
                    ko = subprocess.check_output([xb, "x25519", "-i", r_set["privateKey"]], text=True)
                    km = re.search(r'(?:Public(?:\s*key)?|Password)[^:]*:\s*(\S+)', ko, re.I)
                    if km: pbk = km.group(1)
                except Exception:
                    pass

        try:
            ss_out = subprocess.run(["ss", "-Htan", "state", "established", f"( sport = :{port} )"], capture_output=True, text=True).stdout
            tel["active_conns"] = len([ln for ln in ss_out.splitlines() if ln.strip()])
        except Exception:
            pass

        traffics = {}
        if cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='client_traffics'").fetchone():
            for tr in cur.execute("SELECT email, up, down, enable, expiry_time, total FROM client_traffics WHERE inbound_id=?", (inb_id,)).fetchall():
                traffics[tr[0]] = {"up": tr[1] or 0, "down": tr[2] or 0, "enable": bool(tr[3]), "expiry_time": tr[4] or 0, "total": tr[5] or 0}

        out["inbound"] = {
            "id": inb_id,
            "remark": remark or "Reality",
            "port": port,
            "enable": bool(enable),
            "sni": sni,
            "pbk": pbk,
            "sid": sid,
            "fp": fp,
        }
        server_ip = "SERVER_IP"
        for c in settings.get("clients") or []:
            if not isinstance(c, dict):
                continue
            email = c.get("email") or "client"
            uid = c.get("id") or ""
            flow = c.get("flow") or "xtls-rprx-vision"
            stat = traffics.get(email, {"up": 0, "down": 0, "enable": bool(c.get("enable", True)), "expiry_time": 0, "total": 0})
            tag = urllib.parse.quote(f"{remark or 'Reality'}-{email}")
            host_ip = server_ip or "SERVER_IP"
            vless = f"vless://{uid}@{host_ip}:{port}?type=tcp&security=reality&pbk={pbk}&fp={fp}&sni={sni}&sid={sid}&spx=%2F&flow={flow}#{tag}"
            out["clients"].append({
                "id": uid,
                "email": email,
                "subId": c.get("subId") or "",
                "enable": bool(c.get("enable", True)) and stat["enable"],
                "up": stat["up"],
                "down": stat["down"],
                "limitIp": int(c.get("limitIp") or 0),
                "totalGB": int(c.get("totalGB") or stat.get("total") or 0),
                "expiryTime": int(c.get("expiryTime") or stat.get("expiry_time") or 0),
                "vless": vless,
            })
    conn.close()

out["telemetry"] = tel
print(json.dumps(out, ensure_ascii=False))
"""
    res = run_ssh_python(profile, py_code, timeout=22)
    if not res["ok"]:
        return res

    try:
        data = json.loads(res["stdout"])
    except Exception as e:
        return {"ok": False, "needs_key": False, "error": f"Ошибка чтения JSON с VPS: {e}"}

    for cl in data.get("clients", []):
        cl["vless"] = cl["vless"].replace("@SERVER_IP:", f"@{profile.vps_ip}:")

    creds = data.get("creds") or {}
    if data.get("panel_port"):
        profile.panel_local_port = int(data["panel_port"])
    elif creds.get("panel_local_port"):
        profile.panel_local_port = int(creds["panel_local_port"])

    if data.get("panel_path"):
        profile.panel_path = data["panel_path"]
    elif creds.get("panel_path"):
        profile.panel_path = creds["panel_path"]

    if creds.get("panel_username"):
        profile.panel_username = creds["panel_username"]
    if creds.get("panel_password"):
        profile.panel_password = creds["panel_password"]
    if data.get("inbound") and data["inbound"].get("sni"):
        profile.active_donor = data["inbound"]["sni"]
    if data.get("ru_policy") in ("block", "allow", "unknown"):
        profile.ru_policy = data["ru_policy"]

    eff_key = _resolve_effective_ssh_key(profile)
    if eff_key and profile.ssh_key != eff_key:
        profile.ssh_key = eff_key

    upsert_server(profile, set_active=False)
    return {"ok": True, "data": data, "profile": profile.__dict__}


def add_client_on_server(profile: ServerProfile, raw_name: str) -> Dict[str, Any]:
    """Добавляет нового VLESS-REALITY клиента к существующему inbound на порту 443."""
    clean_name = re.sub(r"[^A-Za-z0-9._@-]", "", (raw_name or "").strip().replace(" ", "-"))
    if not clean_name:
        return {"ok": False, "error": "Имя клиента должно содержать латиницу, цифры или символы ._@-"}

    py_code = r"""
import json, os, re, secrets, sqlite3, subprocess, sys, uuid

client_name = sys.argv[1]
db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print(json.dumps({"ok": False, "error": "База /etc/x-ui/x-ui.db не найдена"}))
    sys.exit(0)

subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    row = cur.execute(
        "SELECT id, remark, port, settings, stream_settings FROM inbounds "
        "WHERE protocol='vless' ORDER BY CASE WHEN port=443 THEN 0 ELSE 1 END, enable DESC, id ASC LIMIT 1"
    ).fetchone()
    if not row:
        print(json.dumps({"ok": False, "error": "Активный VLESS inbound не найден"}))
        sys.exit(0)

    inbound_id, remark, port, settings_raw, stream_raw = row
    settings = json.loads(settings_raw)
    stream = json.loads(stream_raw)
    clients = settings.setdefault("clients", [])
    if any(isinstance(c, dict) and c.get("email") == client_name for c in clients):
        print(json.dumps({"ok": False, "error": f"Клиент '{client_name}' уже существует"}))
        sys.exit(0)

    new_uuid = str(uuid.uuid4())
    new_sub = secrets.token_hex(8)
    clients.append({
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
    })

    cur.execute("UPDATE inbounds SET settings = ? WHERE id = ?", (json.dumps(settings), inbound_id))
    if cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='client_traffics'").fetchone():
        cur.execute(
            "INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) "
            "VALUES (?, 1, ?, 0, 0, 0, 0, 0)",
            (inbound_id, client_name),
        )
    conn.commit()

    r_set = stream.get("realitySettings") or {}
    r_sub = r_set.get("settings") or {}
    pbk = r_sub.get("publicKey") or ""
    if not pbk and r_set.get("privateKey"):
        xb = "/usr/local/x-ui/bin/xray-linux-amd64"
        if os.path.exists(xb):
            ko = subprocess.check_output([xb, "x25519", "-i", r_set["privateKey"]], text=True)
            km = re.search(r'(?:Public(?:\s*key)?|Password)[^:]*:\s*(\S+)', ko, re.I)
            if km: pbk = km.group(1)

    sni = (r_set.get("serverNames") or [""])[0] or (r_set.get("dest", "").split(":")[0])
    sid = (r_set.get("shortIds") or [""])[0]
    fp = r_sub.get("fingerprint") or "chrome"
    print(json.dumps({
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
    }, ensure_ascii=False))
finally:
    if conn is not None:
        conn.close()
    subprocess.run(["systemctl", "start", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
"""
    info = _run_vps_json(profile, py_code, args=[clean_name], timeout=25)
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
    """Удаляет клиента по email из inbound на порту 443 и таблицы client_traffics."""
    if not email:
        return {"ok": False, "error": "Не указано имя клиента"}

    py_code = r"""
import json, os, sqlite3, subprocess, sys

target_email = sys.argv[1]
db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print(json.dumps({"ok": False, "error": "База x-ui.db не найдена"}))
    sys.exit(0)

subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    row = cur.execute(
        "SELECT id, settings FROM inbounds WHERE protocol='vless' ORDER BY CASE WHEN port=443 THEN 0 ELSE 1 END, enable DESC, id ASC LIMIT 1"
    ).fetchone()
    if not row:
        print(json.dumps({"ok": False, "error": "Inbound не найден"}))
        sys.exit(0)

    inbound_id, settings_raw = row
    settings = json.loads(settings_raw)
    clients = settings.get("clients") or []
    new_clients = [c for c in clients if not (isinstance(c, dict) and c.get("email") == target_email)]
    if len(new_clients) == len(clients):
        print(json.dumps({"ok": False, "error": f"Клиент '{target_email}' не найден"}))
        sys.exit(0)
    if len(new_clients) == 0:
        print(json.dumps({"ok": False, "error": "Нельзя удалить последнего единственного клиента"}))
        sys.exit(0)

    settings["clients"] = new_clients
    cur.execute("UPDATE inbounds SET settings = ? WHERE id = ?", (json.dumps(settings), inbound_id))
    if cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='client_traffics'").fetchone():
        cur.execute("DELETE FROM client_traffics WHERE inbound_id = ? AND email = ?", (inbound_id, target_email))
    conn.commit()
    print(json.dumps({"ok": True}))
finally:
    if conn is not None:
        conn.close()
    subprocess.run(["systemctl", "start", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
"""
    return _run_vps_json(profile, py_code, args=[email], timeout=25)


def toggle_client_on_server(profile: ServerProfile, email: str, enable: bool) -> Dict[str, Any]:
    """Включает или временно отключает клиента на VPS без удаления UUID и статистики."""
    if not email:
        return {"ok": False, "error": "Не указано имя клиента"}

    py_code = r"""
import json, os, sqlite3, subprocess, sys

target_email = sys.argv[1]
want_enable = sys.argv[2] == "1"
db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print(json.dumps({"ok": False, "error": "База x-ui.db не найдена"}))
    sys.exit(0)

subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    row = cur.execute(
        "SELECT id, settings FROM inbounds WHERE protocol='vless' ORDER BY CASE WHEN port=443 THEN 0 ELSE 1 END, enable DESC, id ASC LIMIT 1"
    ).fetchone()
    if not row:
        print(json.dumps({"ok": False, "error": "Inbound не найден"}))
        sys.exit(0)

    inbound_id, settings_raw = row
    settings = json.loads(settings_raw)
    clients = settings.get("clients") or []
    found = False
    for c in clients:
        if isinstance(c, dict) and c.get("email") == target_email:
            c["enable"] = want_enable
            found = True
            break
    if not found:
        print(json.dumps({"ok": False, "error": f"Клиент '{target_email}' не найден"}))
        sys.exit(0)

    cur.execute("UPDATE inbounds SET settings = ? WHERE id = ?", (json.dumps(settings), inbound_id))
    if cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='client_traffics'").fetchone():
        cur.execute("UPDATE client_traffics SET enable = ? WHERE inbound_id = ? AND email = ?", (1 if want_enable else 0, inbound_id, target_email))
    conn.commit()
    print(json.dumps({"ok": True, "email": target_email, "enable": want_enable}))
finally:
    if conn is not None:
        conn.close()
    subprocess.run(["systemctl", "start", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
"""
    return _run_vps_json(profile, py_code, args=[email, "1" if enable else "0"], timeout=25)


def update_client_limits_on_server(
    profile: ServerProfile,
    email: str,
    total_gb: float = 0.0,
    days_valid: int = 0,
    limit_ip: int = 0,
) -> Dict[str, Any]:
    """Обновляет квоту трафика (GB), срок действия (дни, 0 = бессрочно) и лимит IP для клиента."""
    if not email:
        return {"ok": False, "error": "Не указано имя клиента"}
    total_bytes = max(0, int(round(float(total_gb or 0) * (1024 ** 3))))
    days_int = max(0, int(days_valid or 0))
    ip_int = max(0, int(limit_ip or 0))

    py_code = r"""
import json, os, sqlite3, subprocess, sys, time

target_email = sys.argv[1]
total_bytes = int(sys.argv[2])
days_int = int(sys.argv[3])
ip_int = int(sys.argv[4])
expiry_ms = int((time.time() + days_int * 86400) * 1000) if days_int > 0 else 0

db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print(json.dumps({"ok": False, "error": "База x-ui.db не найдена"}))
    sys.exit(0)

subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    row = cur.execute(
        "SELECT id, settings FROM inbounds WHERE protocol='vless' ORDER BY CASE WHEN port=443 THEN 0 ELSE 1 END, enable DESC, id ASC LIMIT 1"
    ).fetchone()
    if not row:
        print(json.dumps({"ok": False, "error": "Inbound не найден"}))
        sys.exit(0)

    inbound_id, settings_raw = row
    settings = json.loads(settings_raw)
    clients = settings.get("clients") or []
    found = False
    for c in clients:
        if isinstance(c, dict) and c.get("email") == target_email:
            c["totalGB"] = total_bytes
            c["expiryTime"] = expiry_ms
            c["limitIp"] = ip_int
            found = True
            break
    if not found:
        print(json.dumps({"ok": False, "error": f"Клиент '{target_email}' не найден"}))
        sys.exit(0)

    cur.execute("UPDATE inbounds SET settings = ? WHERE id = ?", (json.dumps(settings), inbound_id))
    if cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='client_traffics'").fetchone():
        cur.execute(
            "UPDATE client_traffics SET total = ?, expiry_time = ? WHERE inbound_id = ? AND email = ?",
            (total_bytes, expiry_ms, inbound_id, target_email),
        )
    conn.commit()
    print(json.dumps({"ok": True, "email": target_email, "totalGB": total_bytes, "expiryTime": expiry_ms, "limitIp": ip_int}))
finally:
    if conn is not None:
        conn.close()
    subprocess.run(["systemctl", "start", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
"""
    return _run_vps_json(profile, py_code, args=[email, str(total_bytes), str(days_int), str(ip_int)], timeout=25)


def set_ru_policy_on_server(profile: ServerProfile, block_ru: bool) -> Dict[str, Any]:
    """Включает или отключает серверную блокировку Рунета (block russia) в xrayTemplateConfig."""
    py_code = r"""
import json, os, sqlite3, subprocess, sys

block_ru = sys.argv[1] == "1"
db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print(json.dumps({"ok": False, "error": "База x-ui.db не найдена"}))
    sys.exit(0)

DEFAULT_TPL = {
    "api": {"services": ["HandlerService", "LoggerService", "StatsService", "RoutingService"], "tag": "api"},
    "inbounds": [{"listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"rewriteAddress": "127.0.0.1"}, "tag": "api"}],
    "log": {"access": "none", "dnsLog": False, "error": "", "loglevel": "warning", "maskAddress": ""},
    "outbounds": [{"protocol": "freedom", "settings": {}, "tag": "direct"}, {"protocol": "blackhole", "settings": {}, "tag": "blocked"}],
    "policy": {"levels": {"0": {"statsUserDownlink": True, "statsUserUplink": True}}, "system": {"statsInboundDownlink": True, "statsInboundUplink": True, "statsOutboundDownlink": False, "statsOutboundUplink": False}},
    "routing": {"domainStrategy": "AsIs", "rules": [{"inboundTag": ["api"], "outboundTag": "api", "type": "field"}, {"ip": ["geoip:private"], "outboundTag": "blocked", "type": "field"}, {"outboundTag": "blocked", "protocol": ["bittorrent"], "type": "field"}]},
    "stats": {},
}

subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    row = cur.execute("SELECT id, value FROM settings WHERE key='xrayTemplateConfig' ORDER BY id ASC LIMIT 1").fetchone()
    tpl = json.loads(row[1]) if (row and row[1] and row[1].strip()) else dict(DEFAULT_TPL)
    routing = tpl.setdefault("routing", {})
    rules = [
        r for r in (routing.get("rules") or [])
        if not (isinstance(r, dict) and (r.get("ruleTag") == "block russia" or (r.get("outboundTag") == "blocked" and "geoip:ru" in (r.get("ip") or []))))
    ]
    if block_ru:
        ru_rule = {
            "type": "field",
            "ip": ["geoip:ru"],
            "domain": ["domain:ru", "domain:su", "domain:xn--p1ai"],
            "outboundTag": "blocked",
            "ruleTag": "block russia",
        }
        idx = 0
        for i, r in enumerate(rules):
            if isinstance(r, dict) and "api" in (r.get("inboundTag") or []):
                idx = i + 1
                break
        rules.insert(idx, ru_rule)
    routing["rules"] = rules
    val_json = json.dumps(tpl, ensure_ascii=False, indent=2)
    if row:
        cur.execute("UPDATE settings SET value=? WHERE id=?", (val_json, row[0]))
    else:
        cur.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (val_json,))
    conn.commit()
    print(json.dumps({"ok": True, "ru_policy": "block" if block_ru else "allow"}))
finally:
    if conn is not None:
        conn.close()
    subprocess.run(["systemctl", "start", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
"""
    parsed = _run_vps_json(profile, py_code, args=["1" if block_ru else "0"], timeout=25)
    if parsed.get("ok"):
        profile.ru_policy = parsed["ru_policy"]
        upsert_server(profile, set_active=False)
    return parsed


def update_reality_settings_on_server(
    profile: ServerProfile,
    fingerprint: Optional[str] = None,
    regenerate_sid: bool = False,
) -> Dict[str, Any]:
    """Обновляет uTLS fingerprint и/или перегенерирует основной shortId для VLESS-REALITY inbound."""
    clean_fp = (fingerprint or "").strip().lower()
    if clean_fp and clean_fp not in ALLOWED_FINGERPRINTS:
        return {"ok": False, "error": f"Недопустимый fingerprint: {clean_fp}"}
    if not clean_fp and not regenerate_sid:
        return {"ok": False, "error": "Не указаны изменения параметров REALITY"}

    new_sid = secrets.token_hex(4) if regenerate_sid else ""
    py_code = r"""
import json, os, sqlite3, subprocess, sys

new_fp = sys.argv[1]
new_sid = sys.argv[2]
db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print(json.dumps({"ok": False, "error": "База x-ui.db не найдена"}))
    sys.exit(0)

subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    row = cur.execute(
        "SELECT id, stream_settings FROM inbounds WHERE protocol='vless' ORDER BY CASE WHEN port=443 THEN 0 ELSE 1 END, enable DESC, id ASC LIMIT 1"
    ).fetchone()
    if not row:
        print(json.dumps({"ok": False, "error": "Inbound не найден"}))
        sys.exit(0)

    inbound_id, stream_raw = row
    stream = json.loads(stream_raw)
    r_set = stream.setdefault("realitySettings", {})
    r_sub = r_set.setdefault("settings", {})
    if new_fp:
        r_sub["fingerprint"] = new_fp
    if new_sid:
        old_sids = [s for s in (r_set.get("shortIds") or []) if s and s != new_sid]
        r_set["shortIds"] = [new_sid] + old_sids[:3]

    cur.execute("UPDATE inbounds SET stream_settings = ? WHERE id = ?", (json.dumps(stream), inbound_id))
    conn.commit()
    print(json.dumps({
        "ok": True,
        "fp": r_sub.get("fingerprint") or "chrome",
        "sid": (r_set.get("shortIds") or [""])[0],
    }))
finally:
    if conn is not None:
        conn.close()
    subprocess.run(["systemctl", "start", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
"""
    return _run_vps_json(profile, py_code, args=[clean_fp, new_sid], timeout=25)


def restart_xui_on_server(profile: ServerProfile) -> Dict[str, Any]:
    """Перезапускает службу x-ui на VPS и проверяет статус активности."""
    py_code = r"""
import json, subprocess, time
subprocess.run(["systemctl", "restart", "x-ui"], check=False)
time.sleep(1.0)
xui_st = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip()
xray_ok = subprocess.run(["pgrep", "-f", "xray"], capture_output=True, text=True).returncode == 0
print(json.dumps({"ok": xui_st == "active", "xui_status": xui_st, "xray_active": xray_ok}))
"""
    res = _run_vps_json(profile, py_code, timeout=25)
    if res.get("ok"):
        res["message"] = "Служба x-ui перезапущена и активна."
    elif "error" not in res:
        res["error"] = f"После перезапуска статус x-ui: {res.get('xui_status', 'unknown')}"
    return res


def fetch_server_logs(profile: ServerProfile, lines: int = 80) -> Dict[str, Any]:
    """Забирает последние строки системного журнала x-ui и логов Xray."""
    line_count = max(10, min(300, int(lines or 80)))
    py_code = r"""
import json, os, subprocess, sys

n = int(sys.argv[1])
j_out = subprocess.run(
    ["journalctl", "-u", "x-ui", "-n", str(n), "--no-pager"],
    capture_output=True, text=True, errors="ignore"
).stdout

xray_err = ""
for cand in ("/usr/local/x-ui/error.log", "/var/log/x-ui/error.log", "/var/log/xray/error.log"):
    if os.path.exists(cand) and os.path.getsize(cand) > 0:
        try:
            with open(cand, "r", encoding="utf-8", errors="ignore") as f:
                xray_err = "".join(f.readlines()[-min(n, 60):])
            break
        except Exception:
            pass

print(json.dumps({"ok": True, "journal": j_out, "xray_error_log": xray_err}, ensure_ascii=False))
"""
    return _run_vps_json(profile, py_code, args=[str(line_count)], timeout=20)


def switch_donor_for_server(profile: ServerProfile, new_donor: str, force: bool = False) -> Dict[str, Any]:
    """Переключает SNI-донора на выбранном сервере с pre-flight проверкой."""
    clean_donor = new_donor.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0].strip().lower()
    if not clean_donor:
        return {"ok": False, "error": "Укажите корректный домен"}

    if not force:
        scan_res = RealityScanner(timeout=3.5).check_single_domain(clean_donor)
        if scan_res.is_cdn:
            return {"ok": False, "error": f"Домен за CDN ({scan_res.cdn_provider}) — не подходит для REALITY."}
        if not scan_res.supports_tls13:
            return {"ok": False, "error": f"Нет TLS 1.3 (получен {scan_res.tls_version})."}
        if not scan_res.supports_h2:
            return {"ok": False, "error": "Нет поддержки ALPN HTTP/2 (h2)."}

    auth = check_ssh_key_auth(profile)
    if not auth["ok"]:
        return {"ok": False, "needs_key": True, "error": "Для смены донора из GUI сначала привяжите SSH-ключ (кнопка в карточке сервера)."}

    cfg = RadarConfig()
    cfg.vps_ip = profile.vps_ip
    cfg.vps_port = int(profile.vps_port)
    cfg.ssh_port = int(profile.ssh_port)
    cfg.ssh_user = profile.ssh_user
    cfg.ssh_key = auth.get("ssh_key") or profile.ssh_key
    cfg.active_donor = profile.active_donor

    ok, msg, creds = apply_donor_on_server(cfg, clean_donor)
    if not ok:
        return {"ok": False, "needs_key": "Отказано в доступе" in msg, "error": msg}

    profile.active_donor = clean_donor
    upsert_server(profile, set_active=False)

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


def backup_server_db(profile: ServerProfile, backups_root: Path) -> Dict[str, Any]:
    """Скачивает x-ui.db и credentials с VPS в локальную папку backups/."""
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    dest_dir = backups_root / f"{profile.vps_ip.replace('.', '_')}_{stamp}"
    dest_dir.mkdir(parents=True, exist_ok=True)

    scp_cmd = _scp_base_args(profile)
    db_target = str(dest_dir / "x-ui.db")
    res_db = subprocess.run(
        scp_cmd + [f"{profile.ssh_user}@{profile.vps_ip}:/etc/x-ui/x-ui.db", db_target],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if res_db.returncode != 0:
        err = (res_db.stderr or "").strip()
        needs_key = "Permission denied" in err
        return {
            "ok": False,
            "needs_key": needs_key,
            "error": "Нужен SSH-ключ для скачивания бэкапа." if needs_key else (err or "Ошибка SCP"),
        }

    subprocess.run(
        scp_cmd + [f"{profile.ssh_user}@{profile.vps_ip}:/root/reality-forge-credentials.txt", str(dest_dir / "reality-forge-credentials.txt")],
        capture_output=True,
        text=True,
        timeout=15,
    )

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
    prefix = f"{profile.vps_ip.replace('.', '_')}_"
    items: List[Dict[str, Any]] = []
    for entry in sorted(backups_root.iterdir(), key=lambda p: p.name, reverse=True):
        if not entry.is_dir() or not entry.name.startswith(prefix):
            continue
        db_file = entry / "x-ui.db"
        if not db_file.is_file():
            continue
        stamp_part = entry.name[len(prefix):]
        items.append({
            "folder": entry.name,
            "rel_db_path": f"{entry.name}/x-ui.db",
            "created_at": stamp_part.replace("_", " "),
            "size_kb": round(db_file.stat().st_size / 1024.0, 1),
            "has_creds": (entry / "reality-forge-credentials.txt").is_file(),
        })
    return items


def restore_server_db(profile: ServerProfile, backup_folder: str, backups_root: Path) -> Dict[str, Any]:
    """Безопасно восстанавливает x-ui.db на VPS из выбранного локального бэкапа с аварийной копией на сервере."""
    if not backup_folder:
        return {"ok": False, "error": "Не указана папка бэкапа"}
    try:
        base = backups_root.resolve()
        db_file = (base / backup_folder / "x-ui.db").resolve()
        db_file.relative_to(base)
    except Exception:
        return {"ok": False, "error": "Недопустимый путь бэкапа"}

    if not db_file.is_file():
        return {"ok": False, "error": "Файл x-ui.db в выбранном бэкапе не найден"}

    scp_cmd = _scp_base_args(profile)
    res_up = subprocess.run(
        scp_cmd + [str(db_file), f"{profile.ssh_user}@{profile.vps_ip}:/tmp/x-ui.restore.db"],
        capture_output=True,
        text=True,
        timeout=35,
    )
    if res_up.returncode != 0:
        err = (res_up.stderr or "").strip()
        needs_key = "Permission denied" in err
        return {"ok": False, "needs_key": needs_key, "error": err or "Ошибка загрузки файла на VPS"}

    py_code = r"""
import json, os, shutil, subprocess, time
src = "/tmp/x-ui.restore.db"
dst = "/etc/x-ui/x-ui.db"
if not os.path.exists(src):
    print(json.dumps({"ok": False, "error": "Временный файл восстановления не найден"}))
else:
    subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if os.path.exists(dst):
        shutil.copy2(dst, dst + ".pre-restore")
    shutil.move(src, dst)
    subprocess.run(["systemctl", "start", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    st = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip()
    print(json.dumps({"ok": st == "active", "xui_status": st, "message": "База x-ui.db восстановлена и панель перезапущена."}))
"""
    return _run_vps_json(profile, py_code, timeout=25)
