"""
Модуль ротации SNI-донора на VPS для Reality Control Center.
Безопасно останавливает x-ui, обновляет настройки Xray в /etc/x-ui/x-ui.db и запускает службу.
"""

import shlex
import subprocess
from typing import Dict, Tuple

from control_center.config import RadarConfig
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
    """Безопасно обновляет /etc/x-ui/x-ui.db на VPS (с остановкой и запуском x-ui) и вычисляет pbk."""
    quoted_donor = shlex.quote(new_donor)
    remote_python_script = f"""python3 - {quoted_donor} << 'EOF'
import sqlite3, json, os, re, subprocess, sys

db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print("ERR: База данных /etc/x-ui/x-ui.db не найдена")
    sys.exit(1)

was_active = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip() == "active"
subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        "SELECT id, stream_settings, settings, port, remark FROM inbounds "
        "WHERE protocol = 'vless' ORDER BY CASE WHEN port = 443 THEN 0 ELSE 1 END, enable DESC, id ASC LIMIT 1"
    )
    row = cur.fetchone()
    if not row:
        print("ERR: Активный Inbound VLESS-REALITY не найден в базе")
        sys.exit(1)

    inbound_id, s_raw, set_raw, port, remark = row
    stream = json.loads(s_raw)
    settings = json.loads(set_raw)
    if "realitySettings" not in stream:
        print("ERR: Поле realitySettings отсутствует в stream_settings")
        sys.exit(1)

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
        xb = "/usr/local/x-ui/bin/xray-linux-amd64"
        if os.path.exists(xb):
            try:
                ko = subprocess.check_output([xb, "x25519", "-i", r_set["privateKey"]], text=True)
                km = re.search(r'(?:Public(?:\\s*key)?|Password)[^:]*:\\s*(\\S+)', ko, re.I)
                if km:
                    pub_key = km.group(1)
            except Exception:
                pass
    fp = r_sub.get("fingerprint", "chrome")
    short_ids = r_set.get("shortIds", [""])
    short_id = short_ids[0] if short_ids else ""
    print(f"OK|{{uid}}|{{pub_key}}|{{short_id}}|{{flow}}|{{port}}|{{remark or 'Reality'}}|{{email}}|{{fp}}")
finally:
    if conn is not None:
        conn.close()
    if was_active:
        subprocess.run(["systemctl", "start", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
EOF
"""

    ssh_cmd = [
        "ssh",
        "-o", "ConnectTimeout=7",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(config.ssh_port),
    ]
    if config.ssh_key:
        ssh_cmd.extend(["-i", config.ssh_key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"])
    ssh_cmd.append(f"{config.ssh_user}@{config.vps_ip}")
    ssh_cmd.append(remote_python_script)

    try:
        res = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=45)
    except subprocess.TimeoutExpired:
        return False, "Таймаут подключения по SSH к серверу.", {}
    except Exception as e:
        return False, f"Ошибка запуска SSH: {str(e)}", {}

    out = (res.stdout or "").strip()
    err = (res.stderr or "").strip()
    if res.returncode != 0:
        if any(m in (err + out) for m in ("Permission denied", "Authentication failed", "Host key verification failed")):
            return False, "Отказано в доступе по SSH. Проверьте ключ.", {}
        return False, f"Ошибка на сервере (код {res.returncode}): {err or out}", {}

    ok_line = next((ln for ln in out.splitlines() if ln.startswith("OK|")), None)
    if not ok_line:
        return False, f"Неожиданный ответ сервера:\n{out or err}", {}

    parts = ok_line.split("|")
    if len(parts) < 8:
        return False, f"Неверный формат ответа: {ok_line}", {}

    creds = {
        "uuid": parts[1],
        "publicKey": parts[2],
        "shortId": parts[3],
        "flow": parts[4] or "xtls-rprx-vision",
        "port": parts[5] or "443",
        "remark": parts[6] or "Reality",
        "email": parts[7] or "user",
        "fingerprint": parts[8] if len(parts) > 8 and parts[8] else "chrome",
        "sni": new_donor,
    }
    return True, "Конфигурация обновлена, служба x-ui перезапущена!", creds
