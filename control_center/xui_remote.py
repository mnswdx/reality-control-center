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

def table_exists(cur, table_name):
    return bool(cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table_name,)).fetchone())

def get_table_info(cur, table_name):
    return cur.execute(f'PRAGMA table_info("{table_name}")').fetchall()

def is_xray_running():
    # Ищем процесс по имени (comm) без '-f', чтобы не ловить родительский 'bash -c ...xray...'
    try:
        r = subprocess.run(["pgrep", "^xray"], capture_output=True, text=True)
        return r.returncode == 0
    except FileNotFoundError:
        pass
    except Exception:
        return False
    if os.path.isdir("/proc"):
        my_pids = {str(os.getpid()), str(os.getppid())}
        for entry in os.listdir("/proc"):
            if not entry.isdigit() or entry in my_pids:
                continue
            try:
                with open(f"/proc/{entry}/comm", "r", encoding="utf-8", errors="ignore") as cf:
                    if cf.read().strip().lower().startswith("xray"):
                        return True
            except Exception:
                pass
            try:
                exe_name = os.path.basename(os.readlink(f"/proc/{entry}/exe")).lower()
                if exe_name.startswith("xray"):
                    return True
            except Exception:
                pass
    return False

def get_first_inbound_client(cur, inbound_id, settings):
    # Возвращает первого клиента инбаунда (поддерживает 3x-ui v3.x даже при пустом settings.clients)
    if table_exists(cur, "clients") and table_exists(cur, "client_inbounds"):
        c_cols = {r[1] for r in get_table_info(cur, "clients")}
        ci_cols = {r[1] for r in get_table_info(cur, "client_inbounds")}
        if "uuid" in c_cols and "email" in c_cols:
            fo_sel = ", ci.flow_override" if "flow_override" in ci_cols else ""
            fl_sel = ", c.flow" if "flow" in c_cols else ""
            en_ord = "c.enable DESC, " if "enable" in c_cols else ""
            row = cur.execute(
                f"SELECT c.uuid, c.email{fl_sel}{fo_sel} FROM clients c "
                f"JOIN client_inbounds ci ON ci.client_id = c.id "
                f"WHERE ci.inbound_id = ? ORDER BY {en_ord}c.id ASC LIMIT 1",
                (inbound_id,),
            ).fetchone()
            if row and row[0]:
                idx = 2
                base_flow = ""
                if "flow" in c_cols:
                    base_flow = str(row[idx] or "")
                    idx += 1
                override_flow = str(row[idx] or "") if "flow_override" in ci_cols else ""
                return {
                    "id": str(row[0] or ""),
                    "email": str(row[1] or "user"),
                    "flow": override_flow or base_flow or "xtls-rprx-vision",
                }
    clients = settings.get("clients") or []
    for c in clients:
        if isinstance(c, dict) and c.get("id"):
            return {
                "id": str(c.get("id") or ""),
                "email": str(c.get("email") or "user"),
                "flow": str(c.get("flow") or "xtls-rprx-vision"),
            }
    return {"id": "", "email": "user", "flow": "xtls-rprx-vision"}

def sync_client_v3_tables(cur, inbound_id, c_obj, overwrite_existing=True):
    # Синхронизирует клиента с таблицами clients и client_inbounds (3x-ui v3.x), если они есть в БД.
    if not isinstance(c_obj, dict) or not table_exists(cur, "clients"):
        return
    email = str(c_obj.get("email") or "").strip()
    uid = str(c_obj.get("id") or "").strip()
    if not email and not uid:
        return

    now_ms = int(time.time() * 1000)
    sub_id = str(c_obj.get("subId") or "")
    flow = str(c_obj.get("flow") or "")
    limit_ip = int(c_obj.get("limitIp") or 0)
    total_gb = int(c_obj.get("totalGB") or 0)
    expiry_time = int(c_obj.get("expiryTime") or 0)
    enable = 1 if c_obj.get("enable", True) else 0
    reset = int(c_obj.get("reset") or 0)

    cols_info = get_table_info(cur, "clients")
    col_names = {r[1] for r in cols_info}
    row = None
    if email:
        row = cur.execute("SELECT id FROM clients WHERE email = ? LIMIT 1", (email,)).fetchone()
    if row is None and uid and "uuid" in col_names:
        row = cur.execute("SELECT id FROM clients WHERE uuid = ? LIMIT 1", (uid,)).fetchone()
    client_row_id = row[0] if row else None

    if client_row_id is not None:
        if overwrite_existing:
            updates = {
                "uuid": uid,
                "flow": flow,
                "limit_ip": limit_ip,
                "total_gb": total_gb,
                "expiry_time": expiry_time,
                "enable": enable,
                "reset": reset,
                "updated_at": now_ms,
            }
            if sub_id:
                updates["sub_id"] = sub_id
            assigns = [(k, v) for k, v in updates.items() if k in col_names]
            if assigns:
                set_sql = ", ".join(f'"{k}" = ?' for k, _ in assigns)
                cur.execute(
                    f"UPDATE clients SET {set_sql} WHERE id = ?",
                    [v for _, v in assigns] + [client_row_id],
                )
    else:
        if not email:
            return
        known = {
            "email": email,
            "sub_id": sub_id,
            "uuid": uid,
            "password": "",
            "auth": "",
            "flow": flow,
            "security": "",
            "reverse": "",
            "limit_ip": limit_ip,
            "limit_hwid": 0,
            "total_gb": total_gb,
            "expiry_time": expiry_time,
            "enable": enable,
            "tg_id": 0,
            "group_name": "",
            "comment": "",
            "reset": reset,
            "reset_day": 0,
            "reset_weekday": 0,
            "reset_max": 0,
            "traffic_reset": "never",
            "traffic_reset_day": 1,
            "created_at": now_ms,
            "updated_at": now_ms,
            "sync_orphaned_at": 0,
            "sync_orphaned_by": 0,
            "wg_devices": "[]",
            "wg_device_limit": 0,
            "wg_private_key": "",
            "wg_public_key": "",
            "wg_allowed_ips": "",
            "wg_pre_shared_key": "",
            "wg_keep_alive": 0,
            "wg_keep_alive_range": "",
            "wg_forwarded_ports": "",
            "secret": "",
            "ad_tag": "",
        }
        ins_cols = []
        ins_vals = []
        for _cid, col_name, col_type, notnull, dflt_val, pk in cols_info:
            if pk:
                continue
            if col_name in known:
                ins_cols.append(col_name)
                ins_vals.append(known[col_name])
            elif notnull and dflt_val is None:
                ctype_u = str(col_type or "").upper()
                ins_cols.append(col_name)
                ins_vals.append(0 if any(t in ctype_u for t in ("INT", "BOOL", "NUM", "REAL")) else "")
        cols_sql = ", ".join(f'"{c}"' for c in ins_cols)
        q_sql = ", ".join("?" for _ in ins_cols)
        cur.execute(f"INSERT INTO clients ({cols_sql}) VALUES ({q_sql})", ins_vals)
        client_row_id = cur.lastrowid

    if client_row_id is not None and table_exists(cur, "client_inbounds"):
        ci_cols_info = get_table_info(cur, "client_inbounds")
        ci_cols = {r[1] for r in ci_cols_info}
        exists_link = cur.execute(
            "SELECT 1 FROM client_inbounds WHERE client_id = ? AND inbound_id = ? LIMIT 1",
            (client_row_id, inbound_id),
        ).fetchone()
        if not exists_link:
            ci_data = {"client_id": client_row_id, "inbound_id": inbound_id}
            if "flow_override" in ci_cols:
                ci_data["flow_override"] = flow
            if "created_at" in ci_cols:
                ci_data["created_at"] = now_ms
            for _cid, cname, ctype, notnull, dflt_val, pk in ci_cols_info:
                if pk or cname in ci_data or not (notnull and dflt_val is None):
                    continue
                ctype_u = str(ctype or "").upper()
                ci_data[cname] = 0 if any(t in ctype_u for t in ("INT", "BOOL", "NUM", "REAL")) else ""
            c_names = list(ci_data.keys())
            cols_sql = ", ".join(f'"{c}"' for c in c_names)
            q_sql = ", ".join("?" for _ in c_names)
            cur.execute(f"INSERT INTO client_inbounds ({cols_sql}) VALUES ({q_sql})", [ci_data[c] for c in c_names])
        elif "flow_override" in ci_cols:
            if overwrite_existing:
                cur.execute(
                    "UPDATE client_inbounds SET flow_override = ? WHERE client_id = ? AND inbound_id = ?",
                    (flow, client_row_id, inbound_id),
                )
            elif flow:
                cur.execute(
                    "UPDATE client_inbounds SET flow_override = ? WHERE client_id = ? AND inbound_id = ? AND (flow_override IS NULL OR flow_override = '')",
                    (flow, client_row_id, inbound_id),
                )

def set_client_v3_limits(cur, inbound_id, c_obj):
    # Точечно обновляет только лимиты/срок/updated_at в clients (3x-ui v3.x), не затирая flow, flow_override и enable.
    if not isinstance(c_obj, dict) or not table_exists(cur, "clients"):
        return
    email = str(c_obj.get("email") or "").strip()
    uid = str(c_obj.get("id") or "").strip()
    if not email and not uid:
        return
    col_names = {r[1] for r in get_table_info(cur, "clients")}
    row = None
    if email:
        row = cur.execute("SELECT id FROM clients WHERE email = ? LIMIT 1", (email,)).fetchone()
    if row is None and uid and "uuid" in col_names:
        row = cur.execute("SELECT id FROM clients WHERE uuid = ? LIMIT 1", (uid,)).fetchone()
    if row is None:
        sync_client_v3_tables(cur, inbound_id, c_obj, overwrite_existing=False)
        return
    updates = {
        "limit_ip": int(c_obj.get("limitIp") or 0),
        "total_gb": int(c_obj.get("totalGB") or 0),
        "expiry_time": int(c_obj.get("expiryTime") or 0),
        "updated_at": int(time.time() * 1000),
    }
    assigns = [(k, v) for k, v in updates.items() if k in col_names]
    if assigns:
        set_sql = ", ".join(f'"{k}" = ?' for k, _ in assigns)
        cur.execute(
            f"UPDATE clients SET {set_sql} WHERE id = ?",
            [v for _, v in assigns] + [row[0]],
        )

def set_client_v3_enable(cur, inbound_id, c_obj, want_enable):
    # Точечно обновляет только enable/updated_at в clients (3x-ui v3.x), не затирая total_gb/limit_ip/expiry_time.
    if not isinstance(c_obj, dict) or not table_exists(cur, "clients"):
        return
    email = str(c_obj.get("email") or "").strip()
    uid = str(c_obj.get("id") or "").strip()
    if not email and not uid:
        return
    col_names = {r[1] for r in get_table_info(cur, "clients")}
    row = None
    if email:
        row = cur.execute("SELECT id FROM clients WHERE email = ? LIMIT 1", (email,)).fetchone()
    if row is None and uid and "uuid" in col_names:
        row = cur.execute("SELECT id FROM clients WHERE uuid = ? LIMIT 1", (uid,)).fetchone()
    if row is None:
        sync_client_v3_tables(cur, inbound_id, c_obj, overwrite_existing=False)
        return
    assigns = []
    if "enable" in col_names:
        assigns.append(("enable", 1 if want_enable else 0))
    if "updated_at" in col_names:
        assigns.append(("updated_at", int(time.time() * 1000)))
    if assigns:
        set_sql = ", ".join(f'"{k}" = ?' for k, _ in assigns)
        cur.execute(
            f"UPDATE clients SET {set_sql} WHERE id = ?",
            [v for _, v in assigns] + [row[0]],
        )

def delete_client_v3_tables(cur, inbound_id, target):
    # Удаляет привязку к inbound (и саму запись, если других связей не осталось) в 3x-ui v3.x.
    clean_t = str(target or "").strip()
    if not clean_t or not table_exists(cur, "clients"):
        return
    c_cols = {r[1] for r in get_table_info(cur, "clients")}
    if "uuid" in c_cols:
        row = cur.execute("SELECT id FROM clients WHERE email = ? OR uuid = ? LIMIT 1", (clean_t, clean_t)).fetchone()
    else:
        row = cur.execute("SELECT id FROM clients WHERE email = ? LIMIT 1", (clean_t,)).fetchone()
    if not row:
        return
    client_row_id = row[0]
    if table_exists(cur, "client_inbounds"):
        cur.execute("DELETE FROM client_inbounds WHERE client_id = ? AND inbound_id = ?", (client_row_id, inbound_id))
        rem_cnt = cur.execute("SELECT COUNT(*) FROM client_inbounds WHERE client_id = ?", (client_row_id,)).fetchone()[0]
        if rem_cnt == 0:
            cur.execute("DELETE FROM clients WHERE id = ?", (client_row_id,))
    else:
        cur.execute("DELETE FROM clients WHERE id = ?", (client_row_id,))

def find_inbound_client_record(cur, inbound_id, settings, target_id):
    # Ищет клиента в inbounds.settings, а если его там нет — в таблицах clients/client_inbounds (3x-ui v3.x).
    for c in (settings.get("clients") or []):
        if match_client(c, target_id):
            return c, True
    if not target_id or not table_exists(cur, "clients"):
        return None, False

    c_cols = {r[1] for r in get_table_info(cur, "clients")}
    sel_fields = [f for f in ("id", "email", "uuid", "sub_id", "flow", "limit_ip", "total_gb", "expiry_time", "enable", "reset") if f in c_cols]
    if "email" not in sel_fields:
        return None, False

    cols_sql = ", ".join(f'c."{f}"' for f in sel_fields)
    where_cond = "(c.email = ? OR c.uuid = ?)" if "uuid" in c_cols else "c.email = ?"
    params = (target_id, target_id) if "uuid" in c_cols else (target_id,)

    row = None
    ci_flow = ""
    if table_exists(cur, "client_inbounds"):
        ci_cols = {r[1] for r in get_table_info(cur, "client_inbounds")}
        fo_sel = ", ci.flow_override" if "flow_override" in ci_cols else ""
        res = cur.execute(
            f"SELECT {cols_sql}{fo_sel} FROM clients c "
            f"JOIN client_inbounds ci ON ci.client_id = c.id "
            f"WHERE ci.inbound_id = ? AND {where_cond} LIMIT 1",
            (inbound_id,) + params,
        ).fetchone()
        if res:
            row = res[:len(sel_fields)]
            if "flow_override" in ci_cols:
                ci_flow = str(res[len(sel_fields)] or "")
    else:
        row = cur.execute(f"SELECT {cols_sql} FROM clients c WHERE {where_cond} LIMIT 1", params).fetchone()

    if not row:
        return None, False

    rec = dict(zip(sel_fields, row))
    c_obj = {
        "id": str(rec.get("uuid") or ""),
        "email": str(rec.get("email") or ""),
        "subId": str(rec.get("sub_id") or ""),
        "flow": ci_flow or str(rec.get("flow") or "xtls-rprx-vision"),
        "limitIp": int(rec.get("limit_ip") or 0),
        "totalGB": int(rec.get("total_gb") or 0),
        "expiryTime": int(rec.get("expiry_time") or 0),
        "enable": bool(rec.get("enable", True)),
        "reset": int(rec.get("reset") or 0),
    }
    return c_obj, False

def count_inbound_clients(cur, inbound_id, settings):
    # Считает уникальных клиентов инбаунда по settings.clients и client_inbounds (3x-ui v3.x).
    seen = set()
    for c in (settings.get("clients") or []):
        if not isinstance(c, dict):
            continue
        k = str(c.get("email") or c.get("id") or "").strip()
        if k:
            seen.add(k)
    if table_exists(cur, "clients") and table_exists(cur, "client_inbounds"):
        c_cols = {r[1] for r in get_table_info(cur, "clients")}
        id_sel = ", c.uuid" if "uuid" in c_cols else ""
        for r in cur.execute(
            f"SELECT c.email{id_sel} FROM clients c "
            f"JOIN client_inbounds ci ON ci.client_id = c.id WHERE ci.inbound_id = ?",
            (inbound_id,),
        ).fetchall():
            k = str(r[0] or (r[1] if len(r) > 1 else "") or "").strip()
            if k:
                seen.add(k)
    return len(seen)

def start_xui_and_verify():
    sr = subprocess.run(["systemctl", "start", "x-ui"], capture_output=True, text=True)
    xui_act = False
    xray_ok = False
    for attempt in range(3):
        xui_act = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True).stdout.strip() == "active"
        xray_ok = is_xray_running()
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

_xui_stopped = False
def stop_xui_for_write():
    global _xui_stopped
    if not _xui_stopped:
        subprocess.run(["systemctl", "stop", "x-ui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _xui_stopped = True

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
    if _xui_stopped:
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
    """Собирает атомарный удалённый Python-скрипт мутации x-ui.db с отложенной остановкой и проверкой x-ui/xray."""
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
            "        stop_xui_for_write()\n"
            "        cur.execute(\"UPDATE inbounds SET settings = ? WHERE id = ?\", (json.dumps(settings), inbound_id))\n"
            "\n"
            "    def save_stream():\n"
            "        stop_xui_for_write()\n"
            "        cur.execute(\"UPDATE inbounds SET stream_settings = ? WHERE id = ?\", (json.dumps(stream), inbound_id))\n"
            "\n"
            "    def save_sniffing(new_sn):\n"
            "        stop_xui_for_write()\n"
            "        cur.execute(\"UPDATE inbounds SET sniffing = ? WHERE id = ?\", (json.dumps(new_sn), inbound_id))\n"
            "\n"
            + "\n".join(f"    {line}" if line.strip() else "" for line in clean_body.splitlines())
        )
    else:
        inner = clean_body

    indented = "\n".join(f"    {line}" if line.strip() else "" for line in inner.splitlines())
    return _XUI_DB_MUTATION_TEMPLATE.replace("__INNER_BODY__", indented)
