"""
Модуль ротации SNI-донора на VPS для Reality Control Center.
Безопасно останавливает x-ui, обновляет настройки Xray в /etc/x-ui/x-ui.db и возвращает JSON без коллизий '|'.
"""

import json
import shlex
import subprocess
from typing import Dict, Tuple

from control_center.config import (
    RadarConfig,
    validate_active_donor,
    validate_port,
    validate_ssh_user,
    validate_vps_host,
)
from control_center.scanner import DonorScanResult, RealityScanner


def validate_donor_candidate(donor: str, timeout: float = 3.5) -> Tuple[bool, str, DonorScanResult]:
    """Выполняет Pre-Flight проверку донора перед отправкой на сервер."""
    scanner = RealityScanner(timeout=timeout)
    res = scanner.check_single_domain(donor)

    if res.is_cdn:
        return False, f"Обнаружен CDN ({res.cdn_provider or 'Cloudflare/Akamai'}). Использование вызовет сбой REALITY!", res
    if not res.supports_tls13:
        return False, f"Домен не поддерживает строгий TLS 1.3 (получен {res.tls_version}).", res
    if not res.supports_h2:
        return False, "Домен не поддерживает HTTP/2 (ALPN h2).", res
    if res.http_status in (301, 302, 307, 308):
        loc = f" ({res.redirect_location})" if res.redirect_location else ""
        return False, f"Донор возвращает редирект HTTP {res.http_status}{loc}. Выберите домен с прямым ответом.", res
    if res.score < 60:
        return False, f"Низкий скоринг пригодности ({res.score}/100 баллов).", res
    return True, "Донор прошёл все проверки и готов к применению", res


def apply_donor_on_server(config: RadarConfig, new_donor: str) -> Tuple[bool, str, Dict[str, str]]:
    """Безопасно обновляет /etc/x-ui/x-ui.db на VPS (с остановкой/проверкой запуска x-ui) и возвращает JSON."""
    clean_donor = validate_active_donor(new_donor)
    vps_ip = validate_vps_host(config.vps_ip)
    ssh_port = validate_port(config.ssh_port, 22, "ssh_port")
    ssh_user = validate_ssh_user(config.ssh_user)

    quoted_donor = shlex.quote(clean_donor)
    remote_python_script = f"""python3 - {quoted_donor} << 'EOF'
import glob, json, os, re, shutil, sqlite3, subprocess, sys

db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print(json.dumps({{"ok": False, "error": "База данных /etc/x-ui/x-ui.db не найдена"}}))
    sys.exit(0)

def find_xray_bin():
    cand = shutil.which("xray")
    if cand and os.path.exists(cand):
        return cand
    for p in sorted(glob.glob("/usr/local/x-ui/bin/xray-*")) + ["/usr/local/x-ui/bin/xray", "/usr/local/bin/xray", "/usr/bin/xray"]:
        if os.path.exists(p):
            return p
    return ""

was_active = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip() == "active"
subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
out_payload = None
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    rows = cur.execute("SELECT id, enable, stream_settings, settings, port, remark FROM inbounds WHERE protocol = 'vless' ORDER BY id ASC").fetchall()
    best = None
    best_key = None
    for r in rows:
        inb_id, enable, s_raw, set_raw, port, remark = r
        try:
            st_obj = json.loads(s_raw)
        except Exception:
            st_obj = {{}}
        key = (0 if enable else 1, 0 if "realitySettings" in st_obj else 1, 0 if port == 443 else 1, inb_id)
        if best is None or key < best_key:
            best = (inb_id, st_obj, json.loads(set_raw), port, remark)
            best_key = key

    if not best:
        out_payload = {{"ok": False, "error": "Активный Inbound VLESS-REALITY не найден в базе"}}
    else:
        inbound_id, stream, settings, port, remark = best
        if "realitySettings" not in stream:
            out_payload = {{"ok": False, "error": "Поле realitySettings отсутствует в stream_settings"}}
        else:
            new_sni = sys.argv[1]
            r_set = stream["realitySettings"]
            r_set["dest"] = f"{{new_sni}}:443"
            if "target" in r_set:
                r_set["target"] = f"{{new_sni}}:443"
            r_set["serverNames"] = [new_sni]

            cur.execute("UPDATE inbounds SET stream_settings = ? WHERE id = ?", (json.dumps(stream), inbound_id))
            conn.commit()

            clients = settings.get("clients", [{{}}])
            client = clients[0] if clients else {{}}
            uid = client.get("id", "")
            email = client.get("email", "user")
            flow = client.get("flow", "xtls-rprx-vision")
            r_sub = r_set.get("settings") or {{}}
            pub_key = r_sub.get("publicKey", "")
            if not pub_key and r_set.get("privateKey"):
                xb = find_xray_bin()
                if xb:
                    try:
                        ko = subprocess.check_output([xb, "x25519", "-i", r_set["privateKey"]], text=True)
                        km = re.search(r'(?:Public(?:\\s*key)?|Password)[^:]*:\\s*(\\S+)', ko, re.I)
                        if km:
                            pub_key = km.group(1)
                    except Exception:
                        pass
            short_id = (r_set.get("shortIds") or [""])[0]
            fp = r_sub.get("fingerprint") or "chrome"

            out_payload = {{
                "ok": True,
                "uuid": uid,
                "publicKey": pub_key,
                "shortId": short_id,
                "flow": flow,
                "port": str(port),
                "remark": remark or "Reality",
                "email": email,
                "fingerprint": fp,
                "sni": new_sni,
            }}
finally:
    if conn is not None:
        conn.close()
    if was_active:
        start_res = subprocess.run(["systemctl", "start", "x-ui"], capture_output=True, text=True)
        active_now = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip() == "active"
        if not active_now and (out_payload is None or out_payload.get("ok")):
            err_txt = (start_res.stderr or start_res.stdout or "").strip()
            out_payload = {{"ok": False, "error": f"Служба x-ui не запустилась после правки: {{err_txt or 'проверьте логи'}}"}}
if out_payload is None:
    out_payload = {{"ok": False, "error": "Неизвестная ошибка при изменении x-ui.db"}}
print(json.dumps(out_payload, ensure_ascii=False))
EOF"""

    ssh_cmd = [
        "ssh",
        "-o", "ConnectTimeout=7",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "BatchMode=yes",
        "-p", str(ssh_port),
    ]
    if config.ssh_key:
        ssh_cmd.extend(["-i", config.ssh_key, "-o", "IdentitiesOnly=yes"])
    ssh_cmd.extend(["--", f"{ssh_user}@{vps_ip}", remote_python_script])

    try:
        res = subprocess.run(ssh_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45)
    except subprocess.TimeoutExpired:
        return False, "Таймаут подключения по SSH к серверу.", {}
    except Exception as e:
        return False, f"Ошибка запуска SSH: {e}", {}

    out = (res.stdout or "").strip()
    err = (res.stderr or "").strip()
    if res.returncode != 0:
        if any(m in (err + out) for m in ("Permission denied", "Authentication failed", "Host key verification failed")):
            return False, "Отказано в доступе по SSH. Проверьте ключ.", {}
        return False, f"Ошибка на сервере (код {res.returncode}): {err or out}", {}

    try:
        last_line = out.splitlines()[-1] if out else ""
        payload = json.loads(last_line)
    except Exception:
        return False, f"Неожиданный ответ сервера:\n{out or err}", {}

    if not payload.get("ok"):
        return False, str(payload.get("error") or "Не удалось обновить донора на VPS."), {}

    creds = {
        "uuid": str(payload.get("uuid") or ""),
        "publicKey": str(payload.get("publicKey") or ""),
        "shortId": str(payload.get("shortId") or ""),
        "flow": str(payload.get("flow") or "xtls-rprx-vision"),
        "port": str(payload.get("port") or "443"),
        "remark": str(payload.get("remark") or "Reality"),
        "email": str(payload.get("email") or "user"),
        "fingerprint": str(payload.get("fingerprint") or "chrome"),
        "sni": clean_donor,
    }
    return True, "Конфигурация обновлена, служба x-ui перезапущена!", creds
