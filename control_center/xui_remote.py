"""
Общие шаблоны удалённых Python-скриптов для атомарного взаимодействия с x-ui.db (SQLite) и службами x-ui/xray.
Устраняет дублирование SQLite-логики между switcher.py и vps_ops.py.
"""

REMOTE_XUI_COMMON_PY = r"""
import glob, json, os, re, secrets, shutil, sqlite3, subprocess, sys, time, uuid

def find_xray_bin():
    cand = shutil.which("xray")
    if cand and os.path.exists(cand):
        return cand
    for p in sorted(glob.glob("/usr/local/x-ui/bin/xray-*")) + ["/usr/local/x-ui/bin/xray", "/usr/local/bin/xray", "/usr/bin/xray"]:
        if os.path.exists(p):
            return p
    return ""

def derive_pbk(r_set, r_sub):
    pbk = r_sub.get("publicKey") or ""
    if not pbk and r_set.get("privateKey"):
        xb = find_xray_bin()
        if xb:
            try:
                ko = subprocess.check_output([xb, "x25519", "-i", r_set["privateKey"]], text=True)
                km = re.search(r'(?:Public(?:\s*key)?|Password)[^:]*:\s*(\S+)', ko, re.I)
                if km:
                    pbk = km.group(1)
            except Exception:
                pass
    return pbk

def safe_json_loads(raw, label="JSON", allow_empty=False):
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        if allow_empty:
            return {}
        raise ValueError(f"Пустое поле {label}")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError(f"Поле {label} должно быть JSON-объектом")
    return obj

def pick_best_vless_inbound(cur):
    rows = cur.execute(
        "SELECT id, enable, remark, port, settings, stream_settings, sniffing FROM inbounds WHERE protocol='vless' ORDER BY id ASC"
    ).fetchall()
    best = None
    best_key = None
    for row in rows:
        inb_id, enable, remark, port, s_raw, st_raw, sn_raw = row
        try:
            st_obj = json.loads(st_raw)
            valid_st = isinstance(st_obj, dict)
        except Exception:
            st_obj = {}
            valid_st = False
        try:
            s_obj = json.loads(s_raw)
            valid_s = isinstance(s_obj, dict)
        except Exception:
            valid_s = False
        key = (
            0 if enable else 1,
            0 if (valid_st and valid_s) else 1,
            0 if "realitySettings" in st_obj else 1,
            0 if port == 443 else 1,
            inb_id,
        )
        if best is None or key < best_key:
            best = (inb_id, remark, port, s_raw, st_raw, sn_raw)
            best_key = key
    return best

def match_client(client_obj, target):
    if not isinstance(client_obj, dict) or not target:
        return False
    c_email = str(client_obj.get("email") or "")
    c_id = str(client_obj.get("id") or "")
    return (bool(c_email) and c_email == target) or (bool(c_id) and c_id == target)

def start_xui_and_verify():
    sr = subprocess.run(["systemctl", "start", "x-ui"], capture_output=True, text=True)
    xui_act = False
    xray_ok = False
    for attempt in range(3):
        xui_act = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip() == "active"
        xray_ok = subprocess.run(["pgrep", "-f", "xray"], capture_output=True, text=True).returncode == 0
        if xui_act and xray_ok:
            break
        if attempt < 2:
            time.sleep(0.4)
    err_txt = (sr.stderr or sr.stdout or "").strip()
    return xui_act, xray_ok, err_txt
"""

_XUI_DB_MUTATION_TEMPLATE = REMOTE_XUI_COMMON_PY + r"""
db_path = "/etc/x-ui/x-ui.db"
if not os.path.exists(db_path):
    print(json.dumps({"ok": False, "error": "База /etc/x-ui/x-ui.db не найдена"}, ensure_ascii=False))
    sys.exit(0)

subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
conn = None
_out_payload = None
def emit(obj):
    global _out_payload
    _out_payload = obj

try:
    conn = sqlite3.connect(db_path, timeout=10.0)
    cur = conn.cursor()
__INNER_BODY__
except Exception as e:
    if conn is not None:
        try:
            conn.rollback()
        except Exception:
            pass
    if _out_payload is None or _out_payload.get("ok"):
        emit({"ok": False, "error": f"{type(e).__name__}: {e}"})
finally:
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
    xui_act, xray_ok, err_txt = start_xui_and_verify()
    if not xui_act and (_out_payload is None or _out_payload.get("ok")):
        _out_payload = {"ok": False, "error": f"Служба x-ui не запустилась после изменения: {err_txt or 'проверьте логи'}"}
    elif not xray_ok and (_out_payload is None or _out_payload.get("ok")):
        _out_payload = {"ok": False, "error": "Служба x-ui запущена, но процесс xray не стартовал (проверьте конфигурацию и журнал)."}

if _out_payload is None:
    _out_payload = {"ok": False, "error": "Операция не вернула результат."}
print(json.dumps(_out_payload, ensure_ascii=False))
"""


def build_xui_mutation_script(mutation_body: str, need_inbound: bool = True) -> str:
    """Собирает атомарный удалённый Python-скрипт мутации x-ui.db с гарантированным try/except и стартом x-ui/xray."""
    clean_body = mutation_body.strip("\n")
    if need_inbound:
        inner = (
            "row = pick_best_vless_inbound(cur)\n"
            "if not row:\n"
            "    emit({\"ok\": False, \"error\": \"Активный VLESS inbound не найден\"})\n"
            "else:\n"
            "    inbound_id, remark, port, settings_raw, stream_raw, sniffing_raw = row\n"
            "    settings = safe_json_loads(settings_raw, \"inbounds.settings\")\n"
            "    stream = safe_json_loads(stream_raw, \"inbounds.stream_settings\")\n"
            "    sniffing = safe_json_loads(sniffing_raw, \"inbounds.sniffing\", allow_empty=True)\n"
            "\n"
            "    def save_settings():\n"
            "        cur.execute(\"UPDATE inbounds SET settings = ? WHERE id = ?\", (json.dumps(settings), inbound_id))\n"
            "\n"
            "    def save_stream():\n"
            "        cur.execute(\"UPDATE inbounds SET stream_settings = ? WHERE id = ?\", (json.dumps(stream), inbound_id))\n"
            "\n"
            "    def save_sniffing(new_sn):\n"
            "        cur.execute(\"UPDATE inbounds SET sniffing = ? WHERE id = ?\", (json.dumps(new_sn), inbound_id))\n"
            "\n"
            + "\n".join(f"    {line}" if line.strip() else "" for line in clean_body.splitlines())
        )
    else:
        inner = clean_body

    indented = "\n".join(f"    {line}" if line.strip() else "" for line in inner.splitlines())
    return _XUI_DB_MUTATION_TEMPLATE.replace("__INNER_BODY__", indented)
