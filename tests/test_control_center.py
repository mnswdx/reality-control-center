"""Комплексный набор регрессионных автотестов Reality Control Center (unittest)."""

import ast
import base64
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock as mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as entry_app
import control_center
import control_center.config as cfg_mod
import control_center.routing as rt_mod
import control_center.scanner as sc_mod
import control_center.sentinel as sent_mod
import control_center.switcher as sw_mod
import control_center.tunnel as tun_mod
import control_center.vps_ops as vps_ops
import control_center.web_server as web_srv


def _ephemeral_free_port() -> int:
    """Возвращает эфемерный свободный TCP-порт, не трогая боевой порт 18765."""
    return web_srv._find_free_port(0)


class TestStaticAndVersions(unittest.TestCase):
    def test_python_syntax_all_files(self) -> None:
        for pf in list((ROOT / "control_center").glob("*.py")) + [ROOT / "app.py"]:
            ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))

    def test_version_consistency(self) -> None:
        self.assertEqual(control_center.__version__, "1.5.2")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"v{control_center.__version__}", readme)
        html_raw = (ROOT / "control_center" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("__APP_VERSION__", html_raw)

    def test_cli_port_validation(self) -> None:
        res_bad = subprocess.run(
            [sys.executable, str(ROOT / "app.py"), "--port", "70000"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res_bad.returncode, 2)
        self.assertNotIn("OverflowError", res_bad.stderr + res_bad.stdout)


class TestConfigAndValidation(unittest.TestCase):
    def test_zombie_last_server_does_not_resurrect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_cfg = Path(td) / "config.local.json"
            tmp_cfg.write_text(
                json.dumps({
                    "vps_ip": "198.51.100.10",
                    "vps_port": 443,
                    "ssh_port": 22,
                    "ssh_user": "root",
                    "panel_local_port": 5541,
                    "panel_path": "/secret/",
                }),
                encoding="utf-8",
            )
            with mock.patch("control_center.config.get_local_config_path", return_value=str(tmp_cfg)):
                servers, active_id = cfg_mod.load_servers()
                self.assertEqual(len(servers), 1)
                self.assertEqual(active_id, "srv-default")

                # Удаляем единственный сервер -> должен остаться пустой список без миграции обратно
                servers_after, active_after = cfg_mod.delete_server(active_id)
                self.assertEqual(servers_after, [])
                self.assertEqual(active_after, "")

                reloaded, reloaded_id = cfg_mod.load_servers()
                self.assertEqual(reloaded, [])
                self.assertEqual(reloaded_id, "")
                raw = json.loads(tmp_cfg.read_text(encoding="utf-8"))
                self.assertNotIn("vps_ip", raw)

    def test_profile_injection_and_port_guards(self) -> None:
        with self.assertRaises(ValueError):
            cfg_mod.ServerProfile(id="t1", name="Bad", vps_ip="127.0.0.1 & calc.exe &")
        with self.assertRaises(ValueError):
            cfg_mod.ServerProfile(id="t2", name="BadUser", vps_ip="203.0.113.10", ssh_user="-oProxyCommand=calc")
        with self.assertRaises(ValueError):
            cfg_mod.ServerProfile(id="t3", name="BadPort1", vps_ip="203.0.113.10", vps_port=-5)
        with self.assertRaises(ValueError):
            cfg_mod.ServerProfile(id="t4", name="BadPort2", vps_ip="203.0.113.10", ssh_port=99999)
        with self.assertRaises(ValueError):
            cfg_mod.validate_port(True, label="vps_port")
        # Валидный IPv6 допускается
        srv6 = cfg_mod.ServerProfile(id="v6", name="IPv6", vps_ip="[2001:db8::1]")
        self.assertEqual(srv6.vps_ip, "2001:db8::1")


class TestScannerAndSentinel(unittest.TestCase):
    def test_routing_turbo_link(self) -> None:
        happ_link, happ_payload = rt_mod.generate_happ_turbo_link()
        self.assertTrue(happ_link.startswith("happ://routing/add/"))
        self.assertFalse(happ_payload["FakeDns"])
        self.assertEqual(happ_payload["DomesticDNSIp"], "77.88.8.8")

    def test_scanner_h2_cdn_reprobes_http1_and_tls12_is_risky(self) -> None:
        sc = sc_mod.RealityScanner(timeout=2.0)

        # 1. TLS 1.2 не должен получать GOOD даже при наличии h2, прямом ответе и отличном RTT
        res_tls12 = sc_mod.DonorScanResult(
            domain="tls12.example", supports_tls13=False, tls_version="TLSv1.2",
            supports_h2=True, alpn_selected="h2", is_cdn=False,
            http_checked=True, http_status=200, total_rtt_ms=30.0,
        )
        sc._calculate_score(res_tls12)
        self.assertEqual(res_tls12.grade, "RISKY")

        # 2. Если HTTP-заголовки не получены (http_status=0, http_checked=False), баллы за отсутствие CDN не начисляются
        res_no_http = sc_mod.DonorScanResult(
            domain="opaque.example", supports_tls13=True, tls_version="TLSv1.3",
            supports_h2=True, alpn_selected="h2", is_cdn=False,
            http_checked=False, http_status=0, total_rtt_ms=30.0,
        )
        sc._calculate_score(res_no_http)
        self.assertLess(res_no_http.score, 85)
        self.assertNotEqual(res_no_http.grade, "PERFECT")

        # 3. Реальная проверка переоткрытия http/1.1 для домена с ALPN h2, который на самом деле за Cloudflare
        class _FakeSslH2:
            def __init__(self, alpn: str, payload: bytes):
                self._alpn = alpn
                self._payload = payload
                self._sent = False

            def version(self) -> str:
                return "TLSv1.3"

            def selected_alpn_protocol(self) -> str:
                return self._alpn

            def cipher(self):
                return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

            def getpeercert(self):
                return {"issuer": ((("commonName", "Test CA"),),)}

            def settimeout(self, t):
                pass

            def sendall(self, data):
                pass

            def recv(self, n):
                if self._sent:
                    return b""
                self._sent = True
                return self._payload

            def close(self):
                pass

        alpn_seen = []

        class _FakeCtx:
            def __init__(self):
                self.alpn = []
                self.check_hostname = True
                self.verify_mode = None
                self.minimum_version = None

            def set_alpn_protocols(self, protos):
                self.alpn = list(protos)
                alpn_seen.append(self.alpn)

            def wrap_socket(self, sock, server_hostname=None):
                if self.alpn == ["http/1.1"]:
                    return _FakeSslH2("http/1.1", b"HTTP/1.1 200 OK\r\nCF-RAY: 1234-AMS\r\nServer: cloudflare\r\n\r\n")
                return _FakeSslH2("h2", b"\x00\x00\x00\x04")

        class _DummyConn:
            def close(self):
                pass

        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.50", 443))]), \
             mock.patch("socket.create_connection", return_value=_DummyConn()), \
             mock.patch("ssl.create_default_context", side_effect=lambda: _FakeCtx()):
            scan_cdn = sc.check_single_domain("cdn.example")
        self.assertEqual(alpn_seen, [["h2", "http/1.1"], ["http/1.1"]])
        self.assertTrue(scan_cdn.is_cdn)
        self.assertEqual(scan_cdn.cdn_provider, "Cloudflare")
        self.assertEqual(scan_cdn.grade, "UNUSABLE")

    def test_sentinel_requires_tls13_and_rejects_404_or_foreign_tunnel(self) -> None:
        sen = sent_mod.VpsSentinel(vps_ip="203.0.113.10", panel_port=5541)
        with mock.patch.object(sen, "check_tcp_port", side_effect=[(True, 15.0), (True, 16.0)]), \
             mock.patch.object(sen, "probe_reality_handshake", return_value=(True, "TLSv1.2", "ECDHE-RSA", "OK")), \
             mock.patch.object(sen, "measure_jitter", return_value=([15.0], 15.0, 15.0, 15.0, 0.0)), \
             mock.patch.object(sen, "check_local_panel_tunnel", return_value=(False, 0)):
            rep = sen.run_full_diagnostic()
        self.assertEqual(rep.health_status, "DEGRADED")

        # HTTP 404 на порту не считается активным туннелем к 3x-ui
        with mock.patch.object(sen, "check_tcp_port", return_value=(True, 1.0)), \
             mock.patch("control_center.sentinel.TunnelManager._inspect_port_owner", return_value=("self", "203.0.113.10")), \
             mock.patch("urllib.request.OpenerDirector.open", side_effect=urllib.error.HTTPError("http://127.0.0.1:5541/", 404, "Not Found", {}, None)):
            tun_ok, code = sen.check_local_panel_tunnel()
        self.assertFalse(tun_ok)
        self.assertEqual(code, 404)


class TestTunnelSwitcherAndVpsOps(unittest.TestCase):
    def test_tunnel_cmdline_parsing_port_boundary_and_windows_ps(self) -> None:
        tm_554 = tun_mod.TunnelManager(vps_ip="203.0.113.10", panel_port=554, panel_path="/")
        self.assertEqual(tm_554.get_panel_url(), "http://127.0.0.1:554/")
        # '@' в пути -i и IPv6 target
        cmd_with_at = r'ssh -N -L 554:127.0.0.1:554 -i C:\users@corp\id_ed25519 -- root@[2001:db8::9]'
        self.assertEqual(tm_554._extract_target_from_cmdline(cmd_with_at), "2001:db8::9")
        # Граница порта 554 не должна совпадать с 5541
        self.assertIsNone(tm_554._port_match_regex().search("ssh -N -L 5541:127.0.0.1:5541 root@1.2.3.4"))
        self.assertIsNotNone(tm_554._port_match_regex().search("ssh -N -L 554:127.0.0.1:554 root@1.2.3.4"))

    def test_switcher_json_handles_pipe_in_remark_and_batchmode(self) -> None:
        mock_stdout = "Welcome MOTD\n" + json.dumps({
            "ok": True,
            "uuid": "UUID-1",
            "publicKey": "PK-1",
            "shortId": "abcd1234",
            "flow": "xtls-rprx-vision",
            "port": "8443",
            "remark": "NL | Fast | Node",
            "email": "user|vip",
            "fingerprint": "safari",
            "sni": "www.uva.nl",
        })
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=mock_stdout, stderr="")) as m_ssh:
            ok, _, creds = sw_mod.apply_donor_on_server(cfg_mod.RadarConfig(vps_ip="203.0.113.22", ssh_key=None), "www.uva.nl")
        self.assertTrue(ok)
        self.assertEqual(creds["remark"], "NL | Fast | Node")
        self.assertEqual(creds["fingerprint"], "safari")
        ssh_cmd = m_ssh.call_args[0][0]
        self.assertEqual(m_ssh.call_args.kwargs.get("encoding"), "utf-8")
        self.assertIn("BatchMode=yes", ssh_cmd)
        self.assertIn("--", ssh_cmd)
        sent_script = ssh_cmd[-1]
        self.assertIn("systemctl", sent_script)
        self.assertIn("xray-*", sent_script)
        self.assertIn("realitySettings", sent_script)

        # Проверка, что run_ssh_python явно декодирует вывод в UTF-8 (кириллица вроде '2д 23ч 8м')
        srv_utf = cfg_mod.ServerProfile(id="u1", name="U1", vps_ip="203.0.113.22")
        with mock.patch("control_center.vps_ops.subprocess.run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout='{"uptime_str": "2д 23ч 8м"}', stderr="")) as m_run:
            res_utf = vps_ops.run_ssh_python(srv_utf, "print('ok')")
        self.assertTrue(res_utf["ok"])
        self.assertEqual(m_run.call_args.kwargs.get("encoding"), "utf-8")
        self.assertIn("2д 23ч 8м", res_utf["stdout"])

    def test_ensure_local_ssh_key_recovers_missing_pub_and_safe_install(self) -> None:
        with tempfile.TemporaryDirectory() as td_ssh:
            fake_home = Path(td_ssh)
            ssh_dir = fake_home / ".ssh"
            ssh_dir.mkdir()
            # 1) Запароленный основной ключ -> должен создаться id_ed25519_radar
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "pass", "-f", str(ssh_dir / "id_ed25519")], check=True, capture_output=True)
            # 2) Запароленный/битый id_ed25519_radar без .pub не должен приводить к FileNotFoundError
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "bad", "-f", str(ssh_dir / "id_ed25519_radar")], check=True, capture_output=True)
            (ssh_dir / "id_ed25519_radar.pub").unlink()

            with mock.patch("control_center.vps_ops.Path.home", return_value=fake_home):
                priv_out, pub_out = vps_ops.ensure_local_ssh_key()
                self.assertTrue(priv_out.endswith("id_ed25519_radar"))
                self.assertTrue(vps_ops._is_passwordless_key(Path(priv_out)))
                self.assertIn("ssh-ed25519", pub_out)

            # Экранирование ' в комментарии ключа + -EncodedCommand на Windows (без cmd /c)
            srv = cfg_mod.ServerProfile(id="t1", name="T1", vps_ip="203.0.113.10")
            with mock.patch("control_center.vps_ops.ensure_local_ssh_key", return_value=("C:\\k\\id_ed25519_radar", "ssh-ed25519 AAA user'quoted")), \
                 mock.patch("control_center.vps_ops.subprocess.Popen") as m_popen:
                res_inst = vps_ops.launch_ssh_key_install(srv)
            self.assertIn("'\"'\"'", res_inst["install_cmd"])
            self.assertIn("tail -c 1", res_inst["install_cmd"])
            if os.name == "nt" and m_popen.called:
                cmd_args = m_popen.call_args[0][0]
                self.assertEqual(cmd_args[0], "powershell")
                self.assertIn("-EncodedCommand", cmd_args)
                self.assertNotIn("cmd", cmd_args[0].lower())
                decoded = base64.b64decode(cmd_args[-1]).decode("utf-16le")
                self.assertIn("base64 -d | sh", decoded)

    def test_v6_backup_vless_uri_limits_and_ru_rules(self) -> None:
        # IPv6 VLESS URI и URL-кодирование
        uri = vps_ops._build_vless_uri(
            uid="u-1", host_ip="2001:db8::1", port=443, pbk="PBK+=", fp="chrome",
            sni="www.uva.nl", sid="12ab", flow="xtls-rprx-vision", remark="NL|Fast", email="a b",
        )
        self.assertIn("@[2001:db8::1]:443?", uri)
        self.assertIn("pbk=PBK%2B%3D", uri)

        # IPv6 backup path на Windows и удаление пустого каталога при ошибке SCP
        with tempfile.TemporaryDirectory() as td:
            b_root = Path(td) / "backups"
            srv6 = cfg_mod.ServerProfile(id="v6", name="V6", vps_ip="2001:db8::1")
            with mock.patch("control_center.vps_ops._run_vps_json", return_value={"ok": True, "tmp_path": "/tmp/rcc_bkp_1.db"}), \
                 mock.patch("control_center.vps_ops.subprocess.run", return_value=subprocess.CompletedProcess(["scp"], 1, stdout="", stderr="Connection refused")):
                b_fail = vps_ops.backup_server_db(srv6, b_root)
            self.assertFalse(b_fail["ok"])
            self.assertEqual(list(b_root.iterdir()), [])

        # Отложенный срок в update_client_limits_on_server и отказ на inf
        srv = cfg_mod.ServerProfile(id="s1", name="S1", vps_ip="203.0.113.10")
        inf_res = vps_ops.update_client_limits_on_server(srv, "alice", total_gb=float("inf"))
        self.assertFalse(inf_res["ok"])
        with mock.patch("control_center.vps_ops._run_xui_inbound_mutation", return_value={"ok": True}) as m_mut:
            vps_ops.update_client_limits_on_server(srv, "alice", total_gb=1.2, days_valid=30, limit_ip=2, after_first=True)
        kwargs = m_mut.call_args.kwargs
        self.assertEqual(kwargs["args"][4], "1")
        self.assertIn("-(days_int * 86400 * 1000)", m_mut.call_args[0][1])

        # Раздельное правило block russia (ИЛИ: домены отдельно от geoip:ru)
        with mock.patch("control_center.vps_ops._run_vps_json", return_value={"ok": True, "ru_policy": "block", "domain_strategy": "IPIfNonMatch"}) as m_ru:
            ru_res = vps_ops.set_ru_policy_on_server(srv, True)
        self.assertTrue(ru_res["ok"])
        ru_script = m_ru.call_args[0][1]
        self.assertIn('"domain": ["domain:ru", "domain:su", "domain:xn--p1ai"]', ru_script)
        self.assertIn('"ip": ["geoip:ru"]', ru_script)


class TestHttpServerSecurityAndApi(unittest.TestCase):
    def test_full_http_security_and_api_flows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_cfg = Path(td) / "config.local.json"
            tmp_cfg.write_text(json.dumps({
                "servers": [{"id": "srv-1", "name": "Node 1", "vps_ip": "198.51.100.10", "panel_local_port": 5541, "panel_path": "/p1/"}],
                "active_server_id": "srv-1",
            }), encoding="utf-8")

            with mock.patch("control_center.config.get_local_config_path", return_value=str(tmp_cfg)):
                srv_app = web_srv.create_server(ROOT, port=_ephemeral_free_port())
                srv_app.backups_dir = Path(td) / "backups"
                th = threading.Thread(target=srv_app.httpd.serve_forever, daemon=True)
                th.start()

                try:
                    base = f"http://127.0.0.1:{srv_app.port}"
                    direct_open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

                    def _expect_http(target, code: int) -> None:
                        try:
                            with direct_open(target, timeout=3):
                                pass
                            self.fail(f"Ожидался HTTP {code}")
                        except urllib.error.HTTPError as exc:
                            try:
                                self.assertEqual(exc.code, code)
                            finally:
                                exc.close()

                    # 0. На Windows второй сервер не должен перехватить уже занятый порт
                    if os.name == "nt":
                        with self.assertRaises(OSError):
                            dup = web_srv.create_server(ROOT, port=srv_app.port)
                            if dup.httpd:
                                dup.httpd.server_close()

                    # 1. Защита от DNS Rebinding (чужой Host -> 403, Origin -> 403)
                    req_evil_host = urllib.request.Request(f"{base}/", headers={"Host": f"evil-rebinding.example:{srv_app.port}"})
                    _expect_http(req_evil_host, 403)

                    req_evil_origin = urllib.request.Request(
                        f"{base}/api/servers/probe-all",
                        data=b"{}",
                        headers={"X-Radar-Token": srv_app.token, "Origin": "https://evil.example", "Content-Type": "application/json"},
                        method="POST",
                    )
                    _expect_http(req_evil_origin, 403)

                    # 2. Валидация HTML, DOM IDs, версий и форм на главной странице
                    html = direct_open(f"{base}/", timeout=3).read().decode("utf-8")
                    self.assertIn(srv_app.token, html)
                    self.assertNotIn("__APP_VERSION__", html)
                    self.assertIn(f"v{control_center.__version__}", html)
                    self.assertIn('id="limGb" type="number" step="any"', html)
                    self.assertIn('id="limAfterFirst"', html)
                    dom_ids = set(re.findall(r'\bid="([^"]+)"', html))
                    used_ids = set(re.findall(r'\$\("([^"]+)"\)', html))
                    self.assertEqual(sorted(used_ids - dom_ids), [])

                    # 3. Несуществующий server_id не подменяется на servers[0] -> 404
                    req_404 = urllib.request.Request(
                        f"{base}/api/servers/xui-restart",
                        data=json.dumps({"id": "srv-missing-999"}).encode("utf-8"),
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    _expect_http(req_404, 404)

                    # 4. Валидация профилей (порты -5 / 99999 и shell-инъекции -> 400)
                    for bad_body in (
                        {"vps_ip": "127.0.0.1 & calc.exe"},
                        {"vps_ip": "203.0.113.20", "vps_port": -5},
                        {"vps_ip": "203.0.113.20", "ssh_port": 99999},
                    ):
                        req_bad_srv = urllib.request.Request(
                            f"{base}/api/servers",
                            data=json.dumps(bad_body).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        _expect_http(req_bad_srv, 400)

                    # 5. Токен больше не принимается в query URL (?token=...), только в X-Radar-Token
                    bkp_sub = srv_app.backups_dir / "198_51_100_10_20261127"
                    bkp_sub.mkdir(parents=True, exist_ok=True)
                    (bkp_sub / "x-ui.db").write_bytes(b"SQLITE_FAKE")
                    (bkp_sub / "evil.sh").write_text("bad", encoding="utf-8")

                    _expect_http(f"{base}/api/backup/download?token={srv_app.token}&path=198_51_100_10_20261127/x-ui.db", 403)

                    req_dl_ok = urllib.request.Request(
                        f"{base}/api/backup/download?path=198_51_100_10_20261127/x-ui.db",
                        headers={"X-Radar-Token": srv_app.token},
                    )
                    self.assertEqual(direct_open(req_dl_ok, timeout=3).read(), b"SQLITE_FAKE")

                    req_dl_sh = urllib.request.Request(
                        f"{base}/api/backup/download?path=198_51_100_10_20261127/evil.sh",
                        headers={"X-Radar-Token": srv_app.token},
                    )
                    _expect_http(req_dl_sh, 403)

                    # 6. Переполнение QR -> 400 JSON (а не 500 или RemoteDisconnected)
                    req_qr_big = urllib.request.Request(
                        f"{base}/api/qr",
                        data=json.dumps({"data": "A" * 5000}).encode("utf-8"),
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    _expect_http(req_qr_big, 400)

                    # 7. >2 MB тело -> 413 с Connection: close, без поломки keep-alive клиента
                    conn = http.client.HTTPConnection("127.0.0.1", srv_app.port, timeout=3)
                    conn.putrequest("POST", "/api/scan")
                    conn.putheader("X-Radar-Token", srv_app.token)
                    conn.putheader("Content-Type", "application/json")
                    conn.putheader("Content-Length", str(3 * 1024 * 1024))
                    conn.endheaders()
                    resp_413 = conn.getresponse()
                    self.assertEqual(resp_413.status, 413)
                    conn.close()
                    self.assertTrue(json.loads(direct_open(f"{base}/api/ping", timeout=3).read().decode("utf-8"))["ok"])

                    # 8. Строгий bool ("false" -> False) и float("inf") -> 400
                    with mock.patch("control_center.vps_ops.toggle_client_on_server", return_value={"ok": True}) as m_tog:
                        req_tog = urllib.request.Request(
                            f"{base}/api/servers/client-toggle",
                            data=json.dumps({"id": "srv-1", "email": "alice", "enable": "false"}).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        direct_open(req_tog, timeout=3).read()
                    self.assertIs(m_tog.call_args[0][2], False)

                    req_inf = urllib.request.Request(
                        f"{base}/api/servers/client-limits",
                        data=json.dumps({"id": "srv-1", "email": "alice", "total_gb": "inf"}).encode("utf-8"),
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    _expect_http(req_inf, 400)

                    # 9. Импорт + Sniffing + probe-all + автосброс кэша при смене IP + shutdown
                    fake_imp = {
                        "creds": {"panel_local_port": 5541, "panel_path": "/p1/"},
                        "ru_policy": "block",
                        "domain_strategy": "AsIs",
                        "sniffing": {"enabled": False, "destOverride": []},
                        "inbound": {"id": 1, "remark": "N1", "port": 443, "enable": True, "sni": "www.uva.nl", "pbk": "PK", "sid": "12", "fp": "chrome"},
                        "clients": [{"id": "u1", "email": "alice", "enable": True, "up": 0, "down": 0, "limitIp": 0, "totalGB": 0, "expiryTime": 0, "flow": "xtls-rprx-vision"}],
                        "telemetry": {"cpu_pct": 5.0},
                    }
                    with mock.patch("control_center.vps_ops.run_ssh_python", return_value={"ok": True, "needs_key": False, "stdout": json.dumps(fake_imp)}):
                        req_imp = urllib.request.Request(
                            f"{base}/api/servers/import",
                            data=json.dumps({"id": "srv-1"}).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        self.assertTrue(json.loads(direct_open(req_imp, timeout=3).read().decode("utf-8"))["ok"])

                    with mock.patch("control_center.vps_ops.run_ssh_python", return_value={"ok": True, "needs_key": False, "stdout": json.dumps({"ok": True, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"]}})}):
                        req_sn = urllib.request.Request(
                            f"{base}/api/servers/enable-sniffing",
                            data=json.dumps({"id": "srv-1"}).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        sn_res = json.loads(direct_open(req_sn, timeout=3).read().decode("utf-8"))
                    self.assertTrue(sn_res["ok"] and srv_app.server_cache["srv-1"]["sniffing"]["enabled"])

                    req_upd = urllib.request.Request(
                        f"{base}/api/servers",
                        data=json.dumps({"id": "srv-1", "name": "Node 1 New", "vps_ip": "198.51.100.11"}).encode("utf-8"),
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    self.assertTrue(json.loads(direct_open(req_upd, timeout=3).read().decode("utf-8"))["ok"])
                    self.assertNotIn("srv-1", srv_app.server_cache)

                    req_sd = urllib.request.Request(
                        f"{base}/api/shutdown",
                        data=b"{}",
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    self.assertTrue(json.loads(direct_open(req_sd, timeout=3).read().decode("utf-8"))["ok"])
                    th.join(timeout=3)
                finally:
                    if srv_app.httpd:
                        srv_app.httpd.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
