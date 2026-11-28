# Автотесты веб-приложения Reality Control Center
import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest.mock as mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# 1. Проверка синтаксиса всех Python-файлов репозитория
for pf in list((ROOT / "control_center").glob("*.py")) + [ROOT / "app.py"]:
    ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))

import app as entry_app
import control_center.config as cfg_mod
import control_center.routing as rt_mod
import control_center.scanner as sc_mod
import control_center.sentinel as sent_mod
import control_center.switcher as sw_mod
import control_center.tunnel as tun_mod
import control_center.vps_ops as vps_ops
import control_center.web_server as web_srv

# 2. Тест routing & scanner
happ_link, happ_payload = rt_mod.generate_happ_turbo_link()
assert happ_link.startswith("happ://routing/add/")
assert happ_payload["FakeDns"] is False and happ_payload["DomesticDNSIp"] == "77.88.8.8"

sc = sc_mod.RealityScanner()
res_ok = sc_mod.DonorScanResult(
    domain="www.uva.nl", supports_tls13=True, tls_version="TLSv1.3",
    supports_h2=True, alpn_selected="h2", is_cdn=False,
    http_status=200, total_rtt_ms=42.0,
)
sc._calculate_score(res_ok)
assert res_ok.grade == "PERFECT" and res_ok.score == 100

with mock.patch("control_center.switcher.RealityScanner.check_single_domain", return_value=res_ok):
    valid, _, _ = sw_mod.validate_donor_candidate("www.uva.nl")
    assert valid

# 3. Тест веб-сервера, API, безопасности, DOM IDs и SSH/SCP-моков
with tempfile.TemporaryDirectory() as td:
    tmp_cfg = Path(td) / "config.local.json"
    tmp_cfg.write_text(json.dumps({
        "vps_ip": "198.51.100.10",
        "vps_port": 443,
        "ssh_port": 2222,
        "ssh_user": "root",
        "panel_local_port": 5541,
        "panel_path": "/secret-old/",
        "active_donor": "www.uva.nl",
    }), encoding="utf-8")

    with mock.patch("control_center.config.get_local_config_path", return_value=str(tmp_cfg)):
        servers, _ = cfg_mod.load_servers()
        assert len(servers) == 1 and servers[0].vps_ip == "198.51.100.10"

        srv_app = web_srv.create_server(repo_root=ROOT, port=0)
        srv_app.backups_dir = Path(td) / "backups"
        th = threading.Thread(target=srv_app.httpd.serve_forever, daemon=True)
        th.start()

        try:
            base = f"http://127.0.0.1:{srv_app.port}"
            direct_open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

            # / и целостность DOM IDs
            html = direct_open(f"{base}/", timeout=3).read().decode("utf-8")
            assert "__RADAR_TOKEN__" not in html and srv_app.token in html
            dom_ids = set(re.findall(r'\bid="([^"]+)"', html))
            used_ids = set(re.findall(r'\$\("([^"]+)"\)', html))
            missing = sorted(used_ids - dom_ids)
            assert not missing, f"Отсутствуют DOM ID: {missing}"

            # /api/ping и 403 без токена
            ping_res = json.loads(direct_open(f"{base}/api/ping", timeout=3).read().decode("utf-8"))
            assert ping_res["ok"] and ping_res["app"] == "reality-control-center"
            assert entry_app._is_panel_already_running(srv_app.port) is True

            try:
                direct_open(f"{base}/api/state", timeout=3)
                raise AssertionError("Ожидался 403 без X-Radar-Token")
            except urllib.error.HTTPError as e:
                assert e.code == 403

            # Создание второго сервера
            req_add = urllib.request.Request(
                f"{base}/api/servers",
                data=json.dumps({"name": "Node 2", "vps_ip": "203.0.113.20", "panel_local_port": 5542, "panel_path": "forge-1234"}).encode("utf-8"),
                headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                method="POST",
            )
            add_res = json.loads(direct_open(req_add, timeout=3).read().decode("utf-8"))
            assert add_res["ok"] and add_res["server"]["panel_path"] == "/forge-1234/"
            srv2_id = add_res["server"]["id"]

            # PNG и SVG QR
            req_png = urllib.request.Request(
                f"{base}/api/qr/png",
                data=json.dumps({"data": "vless://test@203.0.113.20:443#ok"}).encode("utf-8"),
                headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                method="POST",
            )
            assert direct_open(req_png, timeout=3).read().startswith(b"\x89PNG")

            # Бэкап и защита от path traversal / недопустимых расширений
            bkp_sub = srv_app.backups_dir / "203_0_113_20_20261127"
            bkp_sub.mkdir(parents=True, exist_ok=True)
            (bkp_sub / "x-ui.db").write_bytes(b"SQLITE_FAKE")
            (bkp_sub / "evil.sh").write_text("#!/bin/sh\necho bad\n", encoding="utf-8")
            try:
                direct_open(f"{base}/api/backup/download?token={srv_app.token}&path=../config.local.json", timeout=3)
                raise AssertionError("Ожидался 403 при path traversal")
            except urllib.error.HTTPError as e:
                assert e.code == 403
            try:
                direct_open(f"{base}/api/backup/download?token={srv_app.token}&path=203_0_113_20_20261127/evil.sh", timeout=3)
                raise AssertionError("Ожидался 403 для расширения .sh")
            except urllib.error.HTTPError as e:
                assert e.code == 403
            assert direct_open(f"{base}/api/backup/download?token={srv_app.token}&path=203_0_113_20_20261127/x-ui.db", timeout=3).read() == b"SQLITE_FAKE"

            # Проверка двойного слэша URL туннеля и невалидного lines у /api/servers/logs
            assert tun_mod.TunnelManager(vps_ip="203.0.113.20", panel_port=5541, panel_path="/").get_panel_url() == "http://127.0.0.1:5541/"
            try:
                req_bad_logs = urllib.request.Request(
                    f"{base}/api/servers/logs",
                    data=json.dumps({"id": srv2_id, "lines": "abc"}).encode("utf-8"),
                    headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                    method="POST",
                )
                direct_open(req_bad_logs, timeout=3)
                raise AssertionError("Ожидался 400 при lines='abc'")
            except urllib.error.HTTPError as e:
                assert e.code == 400

            # Импорт + toggle + limits + reality-settings + sniffing + probe-all с моками
            fake_imp = {
                "creds": {"panel_local_port": 5542, "panel_path": "/forge-1234/", "panel_username": "u", "panel_password": "p"},
                "panel_port": 5542, "panel_path": "/forge-1234/", "ru_policy": "block",
                "domain_strategy": "IPIfNonMatch",
                "sniffing": {"enabled": False, "destOverride": []},
                "inbound": {"id": 1, "remark": "Node2", "port": 443, "enable": True, "sni": "www.uva.nl", "pbk": "PK", "sid": "1234", "fp": "chrome"},
                "clients": [{"id": "u1", "email": "alice", "subId": "s1", "enable": True, "up": 1, "down": 2, "limitIp": 0, "totalGB": 0, "expiryTime": 0, "vless": "vless://u1@SERVER_IP:443#a"}],
                "telemetry": {"cpu_pct": 12.5, "ram_pct": 40.0, "disk_pct": 15.0, "xui_active": True, "xray_active": True, "active_conns": 3},
            }
            with mock.patch("control_center.vps_ops.run_ssh_python", return_value={"ok": True, "needs_key": False, "stdout": json.dumps(fake_imp)}):
                req_imp = urllib.request.Request(
                    f"{base}/api/servers/import",
                    data=json.dumps({"id": srv2_id}).encode("utf-8"),
                    headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                    method="POST",
                )
                imp_res = json.loads(direct_open(req_imp, timeout=3).read().decode("utf-8"))
                assert imp_res["ok"] and imp_res["data"]["telemetry"]["cpu_pct"] == 12.5

            with mock.patch("control_center.vps_ops.run_ssh_python", return_value={"ok": True, "needs_key": False, "stdout": json.dumps({"ok": True, "fp": "safari", "sid": "cafebabe"})}):
                req_rs = urllib.request.Request(
                    f"{base}/api/servers/reality-settings",
                    data=json.dumps({"id": srv2_id, "fingerprint": "safari", "regenerate_sid": True}).encode("utf-8"),
                    headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                    method="POST",
                )
                assert json.loads(direct_open(req_rs, timeout=3).read().decode("utf-8"))["fp"] == "safari"

            # Включение sniffing через API и обновление server_cache
            with mock.patch("control_center.vps_ops.run_ssh_python", return_value={"ok": True, "needs_key": False, "stdout": json.dumps({"ok": True, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"]}})}):
                req_sn = urllib.request.Request(
                    f"{base}/api/servers/enable-sniffing",
                    data=json.dumps({"id": srv2_id}).encode("utf-8"),
                    headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                    method="POST",
                )
                sn_res = json.loads(direct_open(req_sn, timeout=3).read().decode("utf-8"))
                assert sn_res["ok"] and sn_res["sniffing"]["enabled"] is True
                assert srv_app.server_cache[srv2_id]["sniffing"]["enabled"] is True

            # Массовый пинг probe-all (с селективным моком сокета: localhost идёт реально)
            import socket as _sock_mod
            _orig_create_conn = _sock_mod.create_connection

            class _DummySock:
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def close(self): pass

            def _selective_conn(addr, *a, **kw):
                if addr[0] == "127.0.0.1":
                    return _orig_create_conn(addr, *a, **kw)
                return _DummySock()

            with mock.patch("socket.create_connection", side_effect=_selective_conn):
                req_pr = urllib.request.Request(
                    f"{base}/api/servers/probe-all",
                    data=b"{}",
                    headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                    method="POST",
                )
                pr_res = json.loads(direct_open(req_pr, timeout=3).read().decode("utf-8"))
                assert pr_res["ok"] and pr_res["probes"][srv2_id]["ok"] is True and pr_res["probes"][srv2_id]["rtt_ms"] >= 0

            # Изменение IP сервера должно автоматически сбрасывать server_cache
            req_upd = urllib.request.Request(
                f"{base}/api/servers",
                data=json.dumps({"id": srv2_id, "name": "Node 2 Updated", "vps_ip": "203.0.113.21", "panel_local_port": 5542, "panel_path": "/forge-1234/"}).encode("utf-8"),
                headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                method="POST",
            )
            upd_res = json.loads(direct_open(req_upd, timeout=3).read().decode("utf-8"))
            assert upd_res["ok"] and srv2_id not in srv_app.server_cache

            # Зачистка пустой папки бэкапа при ошибке SCP + проверка блокировки редиректа 301 + остановка x-ui в apply_donor_on_server
            fail_bkp_root = Path(td) / "fail_backups"
            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["scp"], 1, stdout="", stderr="Connection refused")):
                b_fail = vps_ops.backup_server_db(cfg_mod.ServerProfile(id="t-bkp", name="TBkp", vps_ip="203.0.113.22"), fail_bkp_root)
                assert not b_fail["ok"] and (not fail_bkp_root.exists() or list(fail_bkp_root.iterdir()) == [])

            res_301 = sc_mod.DonorScanResult(
                domain="redirect.example", supports_tls13=True, tls_version="TLSv1.3",
                supports_h2=True, alpn_selected="h2", is_cdn=False, http_status=301, total_rtt_ms=25.0,
            )
            with mock.patch("control_center.scanner.RealityScanner.check_single_domain", return_value=res_301):
                sw_fail = vps_ops.switch_donor_for_server(cfg_mod.ServerProfile(id="t-sw", name="TSw", vps_ip="203.0.113.22"), "redirect.example", force=False)
                assert not sw_fail["ok"] and "301" in sw_fail["error"]

            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout="OK|UUID|PK|SID|xtls-rprx-vision|443|Reality|user|safari\n", stderr="")) as m_ssh:
                ok_sw, _, creds_sw = sw_mod.apply_donor_on_server(cfg_mod.RadarConfig(vps_ip="203.0.113.22"), "www.uva.nl")
                assert ok_sw and creds_sw["publicKey"] == "PK" and creds_sw["fingerprint"] == "safari"
                sent_script = m_ssh.call_args[0][0][-1]
                assert "systemctl" in sent_script and "stop" in sent_script and "x25519" in sent_script

            # Shutdown
            req_sd = urllib.request.Request(
                f"{base}/api/shutdown",
                data=b"{}",
                headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                method="POST",
            )
            assert json.loads(direct_open(req_sd, timeout=3).read().decode("utf-8"))["ok"]
            th.join(timeout=3)
        finally:
            if srv_app.httpd:
                srv_app.httpd.server_close()

# 4. Тест фильтра passphrase у SSH-ключей
with tempfile.TemporaryDirectory() as td_ssh:
    fake_home = Path(td_ssh)
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir()
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "pass", "-f", str(ssh_dir / "id_ed25519")], check=True, capture_output=True)
    with mock.patch("control_center.vps_ops.Path.home", return_value=fake_home):
        priv_out, _ = vps_ops.ensure_local_ssh_key()
        assert priv_out.endswith("id_ed25519_radar") and vps_ops._is_passwordless_key(Path(priv_out))

print("CONTROL_CENTER_TESTS_PASSED")
