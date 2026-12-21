"""
Модуль ротации SNI-донора на VPS для Reality Control Center.
Безопасно останавливает x-ui, обновляет настройки Xray в /etc/x-ui/x-ui.db и возвращает JSON без коллизий '|'.
"""

import base64
import json
import os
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
from control_center.scanner import DonorScanResult, RealityScanner, is_ru_zone_domain
from control_center.xui_remote import build_xui_mutation_script


def evaluate_donor_scan(res: DonorScanResult, raw_donor: str = "") -> Tuple[bool, str]:
    """Проверяет результат сканирования домена на соответствие требованиям REALITY."""
    if res.is_ru_domain or is_ru_zone_domain(raw_donor or res.domain):
        return (
            False,
            "Домен российской зоны (.ru / .su / .рф) не подходит для маскировки зарубежного VPS "
            "(риск детекта ТСПУ из-за несоответствия SNI/GeoIP и сбоя fallback).",
        )
    if res.is_cdn:
        return False, f"Обнаружен CDN ({res.cdn_provider or 'Cloudflare/Akamai'}). Использование вызовет сбой REALITY!"
    if not res.supports_tls13:
        return False, f"Домен не поддерживает строгий TLS 1.3 (получен {res.tls_version})."
    if not res.supports_h2:
        return False, "Домен не поддерживает HTTP/2 (ALPN h2)."
    if res.http_status in (301, 302, 307, 308):
        loc = f" ({res.redirect_location})" if res.redirect_location else ""
        return False, f"Донор возвращает редирект HTTP {res.http_status}{loc}. Выберите домен с прямым ответом."
    if res.http_status >= 400:
        return False, f"Донор отвечает ошибкой HTTP {res.http_status}. Выберите рабочий домен с кодом 2xx."
    if not res.http_checked and res.http_status == 0:
        return False, "Не удалось получить HTTP-ответ донора (проверка CDN не подтверждена)."
    if res.score < 60:
        return False, f"Низкий скоринг пригодности ({res.score}/100 баллов)."
    return True, "Донор прошёл все проверки и готов к применению"


def validate_donor_candidate(donor: str, timeout: float = 3.5) -> Tuple[bool, str, DonorScanResult]:
    """Выполняет Pre-Flight проверку донора перед отправкой на сервер."""
    res = RealityScanner(timeout=timeout).check_single_domain(donor)
    ok, msg = evaluate_donor_scan(res, donor)
    return ok, msg, res


def apply_donor_on_server(config: RadarConfig, new_donor: str) -> Tuple[bool, str, Dict[str, str]]:
    """Безопасно обновляет /etc/x-ui/x-ui.db на VPS (с остановкой/проверкой запуска x-ui и xray) и возвращает JSON."""
    clean_donor = validate_active_donor(new_donor)
    vps_ip = validate_vps_host(config.vps_ip)
    ssh_port = validate_port(config.ssh_port, 22, "ssh_port")
    ssh_user = validate_ssh_user(config.ssh_user)

    mutation_body = r"""
if "realitySettings" not in stream or not isinstance(stream.get("realitySettings"), dict):
    emit({"ok": False, "error": "Поле realitySettings отсутствует в stream_settings"})
else:
    new_sni = sys.argv[1]
    r_set = stream["realitySettings"]
    r_set["dest"] = f"{new_sni}:443"
    if "target" in r_set:
        r_set["target"] = f"{new_sni}:443"
    r_set["serverNames"] = [new_sni]

    save_stream()
    conn.commit()

    client = get_first_inbound_client(cur, inbound_id, settings)
    uid = client.get("id", "")
    email = client.get("email") or "user"
    flow = client.get("flow", "xtls-rprx-vision")
    r_sub = r_set.get("settings") or {}
    pub_key = derive_pbk(r_set, r_sub)
    short_id = (r_set.get("shortIds") or [""])[0]
    fp = r_sub.get("fingerprint") or "chrome"

    emit({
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
    })
"""
    py_script = build_xui_mutation_script(mutation_body, need_inbound=True).replace("\r\n", "\n")
    quoted_donor = shlex.quote(clean_donor)
    loader = "import sys,base64;exec(base64.b64decode(sys.stdin.read()).decode('utf-8'),{'__name__':'__main__'})"
    remote_python_script = f"python3 -c {shlex.quote(loader)} {quoted_donor}"
    encoded_script = base64.b64encode(py_script.encode("utf-8")).decode("ascii")

    ssh_cmd = [
        "ssh",
        "-o", "ConnectTimeout=7",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "BatchMode=yes",
        "-p", str(ssh_port),
    ]
    if config.ssh_key and os.path.exists(config.ssh_key):
        ssh_cmd.extend(["-i", config.ssh_key, "-o", "IdentitiesOnly=yes"])
    ssh_cmd.extend(["--", f"{ssh_user}@{vps_ip}", remote_python_script])

    try:
        res = subprocess.run(
            ssh_cmd,
            input=encoded_script,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
        )
    except subprocess.TimeoutExpired:
        return False, "Таймаут подключения по SSH к серверу.", {}
    except Exception as e:
        return False, f"Ошибка запуска SSH: {e}", {}

    out = (res.stdout or "").strip()
    err = (res.stderr or "").strip()
    if res.returncode != 0:
        combined = err + "\n" + out
        if "Host key verification failed" in combined or "REMOTE HOST IDENTIFICATION HAS CHANGED" in combined:
            return False, f"Ключ хоста SSH для {vps_ip} изменился или не прошёл проверку. Выполните: ssh-keygen -R {vps_ip}", {}
        if any(m in combined for m in ("Permission denied", "Authentication failed")):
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
