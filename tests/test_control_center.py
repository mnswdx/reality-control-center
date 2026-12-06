"""Комплексный набор регрессионных автотестов Reality Control Center (unittest)."""

import ast
import base64
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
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


def _read_http(opener_open, target, timeout: float = 3.0) -> bytes:
    """Читает HTTP-ответ и гарантированно закрывает соединение/поток (без ResourceWarning)."""
    with opener_open(target, timeout=timeout) as resp:
        return resp.read()


_REAL_SUBPROCESS_RUN = subprocess.run


class TestStaticAndVersions(unittest.TestCase):
    def test_python_syntax_all_files(self) -> None:
        for pf in list((ROOT / "control_center").glob("*.py")) + [ROOT / "app.py"]:
            ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))

    def test_version_consistency(self) -> None:
        self.assertEqual(control_center.__version__, "1.5.7")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"v{control_center.__version__}", readme)
        html_raw = (ROOT / "control_center" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("__APP_VERSION__", html_raw)

    def test_cli_port_validation(self) -> None:
        sub_env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
        res_bad = subprocess.run(
            [sys.executable, str(ROOT / "app.py"), "--port", "70000"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=sub_env,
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
             mock.patch("urllib.request.OpenerDirector.open", side_effect=urllib.error.HTTPError("http://127.0.0.1:5541/", 404, "Not Found", {}, io.BytesIO(b""))):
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

                    # 2. Валидация HTML, DOM IDs, версий, CSP/X-Frame-Options и форм на главной странице
                    with direct_open(f"{base}/", timeout=3) as resp_home:
                        hdrs = {k.lower(): v for k, v in resp_home.headers.items()}
                        html = resp_home.read().decode("utf-8")
                    self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                    self.assertIn("frame-ancestors 'none'", hdrs.get("content-security-policy", ""))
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
                    self.assertEqual(_read_http(direct_open, req_dl_ok), b"SQLITE_FAKE")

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
                    resp_413.read()
                    conn.close()
                    self.assertTrue(json.loads(_read_http(direct_open, f"{base}/api/ping").decode("utf-8"))["ok"])

                    # 8. Строгий bool ("false" -> False) и float("inf") -> 400
                    with mock.patch("control_center.vps_ops.toggle_client_on_server", return_value={"ok": True}) as m_tog:
                        req_tog = urllib.request.Request(
                            f"{base}/api/servers/client-toggle",
                            data=json.dumps({"id": "srv-1", "email": "alice", "enable": "false"}).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        _read_http(direct_open, req_tog)
                    self.assertIs(m_tog.call_args[0][2], False)

                    req_inf = urllib.request.Request(
                        f"{base}/api/servers/client-limits",
                        data=json.dumps({"id": "srv-1", "email": "alice", "total_gb": "inf"}).encode("utf-8"),
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    _expect_http(req_inf, 400)

                    # 9. Импорт + Sniffing + сброс трафика + probe-all + автосброс кэша при смене IP + shutdown
                    fake_imp = {
                        "creds": {"panel_local_port": 5541, "panel_path": "/p1/"},
                        "ru_policy": "block",
                        "domain_strategy": "AsIs",
                        "sniffing": {"enabled": False, "destOverride": []},
                        "inbound": {"id": 1, "remark": "N1", "port": 443, "enable": True, "sni": "www.uva.nl", "pbk": "PK", "sid": "12", "fp": "chrome"},
                        "clients": [{"id": "u1", "email": "alice", "enable": True, "up": 500, "down": 1200, "limitIp": 0, "totalGB": 0, "expiryTime": 0, "flow": "xtls-rprx-vision"}],
                        "telemetry": {"cpu_pct": 5.0},
                    }
                    with mock.patch("control_center.vps_ops.run_ssh_python", return_value={"ok": True, "needs_key": False, "stdout": json.dumps(fake_imp)}):
                        req_imp = urllib.request.Request(
                            f"{base}/api/servers/import",
                            data=json.dumps({"id": "srv-1"}).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        self.assertTrue(json.loads(_read_http(direct_open, req_imp).decode("utf-8"))["ok"])

                    with mock.patch("control_center.vps_ops.run_ssh_python", return_value={"ok": True, "needs_key": False, "stdout": json.dumps({"ok": True, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"]}})}):
                        req_sn = urllib.request.Request(
                            f"{base}/api/servers/enable-sniffing",
                            data=json.dumps({"id": "srv-1"}).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        sn_res = json.loads(_read_http(direct_open, req_sn).decode("utf-8"))
                    self.assertTrue(sn_res["ok"] and srv_app.server_cache["srv-1"]["sniffing"]["enabled"])

                    # Сброс счётчика трафика клиента обновляет server_cache
                    with mock.patch("control_center.vps_ops.reset_client_traffic_on_server", return_value={"ok": True, "email": "alice", "up": 0, "down": 0}) as m_rst:
                        req_rst = urllib.request.Request(
                            f"{base}/api/servers/client-reset-traffic",
                            data=json.dumps({"id": "srv-1", "email": "alice"}).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        rst_res = json.loads(_read_http(direct_open, req_rst).decode("utf-8"))
                    self.assertTrue(rst_res["ok"])
                    m_rst.assert_called_once()
                    self.assertEqual(srv_app.server_cache["srv-1"]["clients"][0]["up"], 0)
                    self.assertEqual(srv_app.server_cache["srv-1"]["clients"][0]["down"], 0)

                    req_rst_bad = urllib.request.Request(
                        f"{base}/api/servers/client-reset-traffic",
                        data=json.dumps({"id": "srv-1", "email": ""}).encode("utf-8"),
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    _expect_http(req_rst_bad, 400)

                    req_upd = urllib.request.Request(
                        f"{base}/api/servers",
                        data=json.dumps({"id": "srv-1", "name": "Node 1 New", "vps_ip": "198.51.100.11"}).encode("utf-8"),
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    self.assertTrue(json.loads(_read_http(direct_open, req_upd).decode("utf-8"))["ok"])
                    self.assertNotIn("srv-1", srv_app.server_cache)

                    req_sd = urllib.request.Request(
                        f"{base}/api/shutdown",
                        data=b"{}",
                        headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                        method="POST",
                    )
                    self.assertTrue(json.loads(_read_http(direct_open, req_sd).decode("utf-8"))["ok"])
                    th.join(timeout=3)
                finally:
                    if srv_app.httpd:
                        srv_app.httpd.server_close()


class TestAuditRegressionSuite(unittest.TestCase):
    """Регрессионные тесты по всем критическим зонам QA-аудита."""

    @staticmethod
    def _create_sample_xui_db(db_path: Path, wal: bool = True, broken_settings: bool = False) -> None:
        conn = sqlite3.connect(str(db_path))
        try:
            if wal:
                conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                "CREATE TABLE inbounds ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, enable INTEGER, remark TEXT, port INTEGER, "
                "protocol TEXT, settings TEXT, stream_settings TEXT, sniffing TEXT)"
            )
            conn.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, value TEXT)")
            conn.execute(
                "CREATE TABLE client_traffics ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, inbound_id INTEGER, enable INTEGER, "
                "email TEXT UNIQUE, up INTEGER, down INTEGER, expiry_time INTEGER, total INTEGER, reset INTEGER)"
            )
            conn.execute("INSERT INTO settings (key, value) VALUES ('webPort', '5541')")
            conn.execute("INSERT INTO settings (key, value) VALUES ('webBasePath', 'secret-p')")
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password TEXT)")
            conn.execute("INSERT INTO users (username, password) VALUES ('panel_admin_db', '$2a$10$exampleBcryptHashValue12345')")

            # Inbound 1: отключённый, чтобы проверить выбор активного id=2
            conn.execute(
                "INSERT INTO inbounds (id, enable, remark, port, protocol, settings, stream_settings, sniffing) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (1, 0, "DisabledNode", 8443, "vless", json.dumps({"clients": []}), json.dumps({}), json.dumps({})),
            )
            s_val = "{broken-json" if broken_settings else json.dumps({
                "clients": [
                    {
                        "id": "uuid-existing-1",
                        "email": "existing1",
                        "flow": "xtls-rprx-vision",
                        "enable": True,
                        "limitIp": 2,
                        "totalGB": 30 * 1024 * 1024,
                        "expiryTime": -86400000,
                    },
                    {
                        "id": "uuid-no-email-2",
                        "email": "",
                        "flow": "xtls-rprx-vision",
                        "enable": True,
                        "limitIp": 0,
                        "totalGB": 0,
                        "expiryTime": 0,
                    },
                ]
            })
            st_val = json.dumps({
                "realitySettings": {
                    "dest": "www.uva.nl:443",
                    "serverNames": ["www.uva.nl"],
                    "shortIds": ["a1b2c3d4"],
                    "settings": {"publicKey": "TEST_PBK", "fingerprint": "chrome"},
                }
            })
            conn.execute(
                "INSERT INTO inbounds (id, enable, remark, port, protocol, settings, stream_settings, sniffing) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (2, 1, "MainReality", 443, "vless", s_val, st_val, json.dumps({"enabled": False, "destOverride": []})),
            )
            conn.execute(
                "INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) VALUES (?, 1, ?, 111, 222, 1799999999000, 0, 0)",
                (2, "existing1"),
            )
            conn.execute(
                "INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) VALUES (?, 1, ?, 99, 88, 0, 0, 0)",
                (1, "alice"),
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _exec_remote_on_local_db(
        py_code: str,
        db_path: Path,
        tmp_dir: Path,
        args: list,
        xui_initially_active: bool = True,
        xray_running: bool = True,
        creds_path: Path = None,
    ) -> tuple:
        """Выполняет сгенерированный remote-скрипт в отдельном Python-процессе против реальной SQLite БД."""
        patched = py_code.replace('"/etc/x-ui/x-ui.db"', repr(str(db_path)))
        patched = patched.replace('dir="/tmp"', f"dir={repr(str(tmp_dir))}")
        if creds_path is not None:
            patched = patched.replace('"/root/reality-forge-credentials.txt"', repr(str(creds_path)))

        log_file = tmp_dir / f"sys_calls_{len(list(tmp_dir.glob('sys_calls_*.json')))}.json"
        harness = f"""
import json, subprocess, sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")
state = {{"xui": {xui_initially_active!r}, "xray": {xray_running!r}, "calls": []}}
_orig_run = subprocess.run
def _fake_run(cmd, *a, **kw):
    if isinstance(cmd, (list, tuple)) and cmd:
        if cmd[0] == "systemctl":
            act = cmd[1] if len(cmd) > 1 else ""
            state["calls"].append(["systemctl", act])
            if act == "is-active":
                return subprocess.CompletedProcess(cmd, 0 if state["xui"] else 3, stdout="active\\n" if state["xui"] else "inactive\\n", stderr="")
            if act == "stop":
                state["xui"] = False
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if act == "start":
                state["xui"] = True
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if act == "restart":
                state["xui"] = True
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[0] == "pgrep":
            state["calls"].append(["pgrep", cmd[-1]])
            return subprocess.CompletedProcess(cmd, 0 if (state["xui"] and state["xray"]) else 1, stdout="1234\\n" if state["xray"] else "", stderr="")
        if cmd[0] == "ss":
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    return _orig_run(cmd, *a, **kw)
subprocess.run = _fake_run
sys.argv = ["remote.py"] + {list(args)!r}
try:
    exec(compile({patched!r}, "<remote_script>", "exec"), {{"__name__": "__main__"}})
finally:
    with open({str(log_file)!r}, "w", encoding="utf-8") as _lf:
        _lf.write(json.dumps(state["calls"]))
"""
        sub_env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
        res = _REAL_SUBPROCESS_RUN(
            [sys.executable, "-c", harness],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=sub_env,
            timeout=15,
        )
        calls = json.loads(log_file.read_text(encoding="utf-8")) if log_file.exists() else []
        last_line = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "{}"
        return res, json.loads(last_line), calls

    def test_corrupt_config_protection_invalid_profiles_and_donor_validation(self) -> None:
        # 1. Битый config.local.json -> .corrupt.<ts> + запрет save_servers / upsert_server без потери данных
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.local.json"
            broken_body = "{invalid_json: [1, 2,"
            cfg_path.write_text(broken_body, encoding="utf-8")

            with mock.patch("control_center.config.get_local_config_path", return_value=str(cfg_path)):
                with self.assertRaises(cfg_mod.ConfigCorruptError):
                    cfg_mod.load_servers()
                with self.assertRaises(cfg_mod.ConfigCorruptError):
                    cfg_mod.upsert_server(cfg_mod.ServerProfile(id="s-new", name="New", vps_ip="203.0.113.55"))

            # Битый файл остался нетронутым, а .corrupt.* создан
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), broken_body)
            corrupt_backups = list(Path(td).glob("config.local.json.corrupt.*"))
            self.assertGreaterEqual(len(corrupt_backups), 1)
            self.assertEqual(corrupt_backups[0].read_text(encoding="utf-8"), broken_body)

            # 2. Невалидный профиль в массиве servers не удаляется молча при сохранении другого профиля (BUG-18)
            valid_srv = {"id": "srv-ok", "name": "OK", "vps_ip": "198.51.100.1", "vps_port": 443}
            invalid_srv = {"id": "srv-bad", "name": "BadPort", "vps_ip": "198.51.100.2", "vps_port": 99999}
            cfg_path.write_text(json.dumps({"servers": [valid_srv, invalid_srv], "active_server_id": "srv-ok"}), encoding="utf-8")

            with mock.patch("control_center.config.get_local_config_path", return_value=str(cfg_path)):
                loaded, _ = cfg_mod.load_servers()
                self.assertEqual([s.id for s in loaded], ["srv-ok"])
                cfg_mod.upsert_server(cfg_mod.ServerProfile(id="srv-ok2", name="OK2", vps_ip="198.51.100.3"))
                raw_after = json.loads(cfg_path.read_text(encoding="utf-8"))
                self.assertIn("srv-bad", [x.get("id") for x in raw_after["servers"]])

        # 3. Граничные кейсы validate_active_donor (BUG-03)
        self.assertEqual(cfg_mod.validate_active_donor("HTTPS://uva.nl/path"), "uva.nl")
        for bad_donor in ("https://", "HTTP://", "-evil-arg", "uva.nl:443", "bad..domain", "localhost", 123, ["uva.nl"]):
            with self.assertRaises(ValueError):
                cfg_mod.validate_active_donor(bad_donor)
        with self.assertRaises(ValueError):
            cfg_mod.validate_active_donor("", default="")

    def test_real_sqlite_wal_mutations_switcher_and_backup_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_path = td_path / "x-ui.db"
            self._create_sample_xui_db(db_path, wal=True, broken_settings=False)
            exp_key = td_path / "explicit.key"
            exp_key.write_text("dummy-key", encoding="utf-8")
            srv = cfg_mod.ServerProfile(id="s-sql", name="SQL", vps_ip="203.0.113.10", ssh_key=str(exp_key))

            # A) Строгая валидация имени клиента ("Иван 2" отклоняется, не режется в "-2") + дубликат client_traffics + was_active=False
            bad_cli = vps_ops.add_client_on_server(srv, "Иван 2")
            self.assertFalse(bad_cli["ok"])

            def _fake_vps_json(profile, py_code, args=None, timeout=25):
                _, payload, _ = self._exec_remote_on_local_db(py_code, db_path, td_path, args or [], xui_initially_active=False, xray_running=True)
                return payload

            with mock.patch("control_center.vps_ops._run_vps_json", side_effect=_fake_vps_json):
                add_res = vps_ops.add_client_on_server(srv, "alice")
            self.assertTrue(add_res["ok"], add_res)

            # Проверяем в реальной БД: alice добавлена в inbound=2, дубликат client_traffics перенесён с inbound 1 -> 2
            chk_conn = sqlite3.connect(str(db_path))
            try:
                tr_row = chk_conn.execute("SELECT inbound_id FROM client_traffics WHERE email='alice'").fetchone()
                self.assertEqual(tr_row[0], 2)
                # При пустом email поддерживается toggle/limits/remove по UUID
                with mock.patch("control_center.vps_ops._run_vps_json", side_effect=_fake_vps_json):
                    tog_uuid = vps_ops.toggle_client_on_server(srv, "uuid-no-email-2", False)
                    lim_uuid = vps_ops.update_client_limits_on_server(srv, "uuid-no-email-2", total_gb=2.5, days_valid=10, limit_ip=3)
                    rst_ex = vps_ops.reset_client_traffic_on_server(srv, "existing1")
                    rst_miss = vps_ops.reset_client_traffic_on_server(srv, "nonexistent-client")
                    rem_uuid = vps_ops.remove_client_on_server(srv, "uuid-no-email-2")
                self.assertTrue(tog_uuid["ok"] and lim_uuid["ok"] and rst_ex["ok"] and rem_uuid["ok"])
                self.assertFalse(rst_miss["ok"])
                ex_tr = chk_conn.execute(
                    "SELECT up, down FROM client_traffics WHERE inbound_id=2 AND email='existing1'"
                ).fetchone()
                self.assertEqual(ex_tr, (0, 0))
            finally:
                chk_conn.close()

            # B) Если xray упал после start x-ui -> мутация должна вернуть ok=False и ошибку про xray
            def _fake_vps_xray_dead(profile, py_code, args=None, timeout=25):
                _, payload, calls = self._exec_remote_on_local_db(py_code, db_path, td_path, args or [], xui_initially_active=False, xray_running=False)
                self.assertIn(["systemctl", "start"], calls)
                return payload

            with mock.patch("control_center.vps_ops._run_vps_json", side_effect=_fake_vps_xray_dead):
                fail_xray = vps_ops.update_reality_settings_on_server(srv, regenerate_sid=True)
            self.assertFalse(fail_xray["ok"])
            self.assertIn("xray", fail_xray["error"].lower())

            # C) Смена донора (switcher.py) на реальной БД + обработка битого JSON без traceback
            def _fake_ssh_subprocess(cmd, **kw):
                script_body = cmd[-1].split("<< 'EOF'\n", 1)[1].rsplit("\nEOF", 1)[0]
                res, _, _ = self._exec_remote_on_local_db(script_body, db_path, td_path, ["www.tudelft.nl"])
                return subprocess.CompletedProcess(cmd, res.returncode, stdout=res.stdout, stderr=res.stderr)

            with mock.patch("control_center.config.get_local_config_path", return_value=str(td_path / "no_cfg.json")):
                cfg_obj = cfg_mod.RadarConfig(vps_ip="203.0.113.10", ssh_key=None)
                with mock.patch("control_center.switcher.subprocess.run", side_effect=_fake_ssh_subprocess):
                    ok_sw, msg_sw, creds_sw = sw_mod.apply_donor_on_server(cfg_obj, "www.tudelft.nl")
                self.assertTrue(ok_sw, msg_sw)
                self.assertEqual(creds_sw["sni"], "www.tudelft.nl")

                # Битый JSON в inbound=2 -> switcher возвращает чистый JSON ok=False вместо traceback + поднимает x-ui
                bad_db = td_path / "broken_json.db"
                self._create_sample_xui_db(bad_db, wal=True, broken_settings=True)

                def _fake_ssh_bad(cmd, **kw):
                    script_body = cmd[-1].split("<< 'EOF'\n", 1)[1].rsplit("\nEOF", 1)[0]
                    res, _, calls = self._exec_remote_on_local_db(script_body, bad_db, td_path, ["www.uva.nl"], xui_initially_active=False)
                    self.assertIn(["systemctl", "start"], calls)
                    return subprocess.CompletedProcess(cmd, res.returncode, stdout=res.stdout, stderr=res.stderr)

                with mock.patch("control_center.switcher.subprocess.run", side_effect=_fake_ssh_bad):
                    ok_bad_sw, err_bad_sw, _ = sw_mod.apply_donor_on_server(cfg_obj, "www.uva.nl")
                self.assertFalse(ok_bad_sw)
                self.assertTrue(bool(err_bad_sw))

            # D) import_server_state: приоритет положительного expiry_time из client_traffics + минимальный patch + сохранность ssh_key
            creds_file = td_path / "creds.txt"
            creds_file.write_text("Локальный порт: 5541\nСекретный URL-путь: /secret-p/\n", encoding="utf-8")
            cfg_file = td_path / "config.local.json"
            srv_imp = cfg_mod.ServerProfile(
                id="s-imp",
                name="Imp",
                vps_ip="203.0.113.10",
                panel_local_port=5541,
                panel_path="/secret-p/",
                active_donor="www.tudelft.nl",
                ru_policy="unknown",
                ssh_key=str(exp_key),
            )
            with mock.patch("control_center.config.get_local_config_path", return_value=str(cfg_file)):
                cfg_mod.upsert_server(srv_imp)

                def _fake_imp_json(profile, py_code, args=None, timeout=22):
                    _, payload, _ = self._exec_remote_on_local_db(py_code, db_path, td_path, args or [], creds_path=creds_file)
                    return payload

                with mock.patch("control_center.vps_ops._run_vps_json", side_effect=_fake_imp_json):
                    imp1 = vps_ops.import_server_state(srv_imp)
                    self.assertTrue(imp1["ok"])
                    self.assertEqual(imp1["profile"]["panel_username"], "panel_admin_db")
                    self.assertTrue(imp1["data"]["panel_password_hashed"])
                    self.assertEqual(imp1["profile"]["panel_password"], "")
                    cl_ex = next(c for c in imp1["data"]["clients"] if c["email"] == "existing1")
                    self.assertEqual(cl_ex["expiryTime"], 1799999999000)

                    # Повторный импорт с неизменными полями не вызывает перезапись config.local.json
                    mtime_before = cfg_file.stat().st_mtime_ns
                    with mock.patch("control_center.vps_ops.update_existing_server_fields") as m_upd:
                        imp2 = vps_ops.import_server_state(srv_imp)
                    self.assertTrue(imp2["ok"])
                    m_upd.assert_not_called()
                    self.assertEqual(cfg_file.stat().st_mtime_ns, mtime_before)

                    srv_missing_key = cfg_mod.ServerProfile(id="s-k", name="K", vps_ip="203.0.113.10", ssh_key=str(td_path / "missing.key"))
                    self.assertIsNone(vps_ops._resolve_effective_ssh_key(srv_missing_key))

            # E) backup_server_db: при сбое snapshot_script не качает живую БД + чистит tmp_path при ошибке sqlite3.backup
            bkp_root = td_path / "backups"
            with mock.patch("control_center.vps_ops._run_vps_json", return_value={"ok": False, "needs_key": False, "error": "snapshot fail"}), \
                 mock.patch("control_center.vps_ops.subprocess.run") as m_scp:
                bkp_err = vps_ops.backup_server_db(srv, bkp_root)
            self.assertFalse(bkp_err["ok"])
            m_scp.assert_not_called()

            captured_snap = []
            with mock.patch("control_center.vps_ops._run_vps_json", side_effect=lambda p, code, **kw: (captured_snap.append(code) or {"ok": False, "error": "stop"})):
                vps_ops.backup_server_db(srv, bkp_root)
            snap_dir = td_path / "snap_tmp"
            snap_dir.mkdir()
            snap_inject = (
                "import sqlite3\n"
                "_real_conn = sqlite3.connect\n"
                "class _FailBackupConn:\n"
                "    def __init__(self, c): self._c = c\n"
                "    def backup(self, *a, **kw): raise RuntimeError('disk full')\n"
                "    def close(self): return self._c.close()\n"
                "    def __getattr__(self, n): return getattr(self._c, n)\n"
                "def _wrapped_conn(p, *a, **kw):\n"
                "    c = _real_conn(p, *a, **kw)\n"
                "    return _FailBackupConn(c) if 'rcc_bkp_' not in str(p) else c\n"
                "sqlite3.connect = _wrapped_conn\n"
            )
            res_snap, snap_fail_out, _ = self._exec_remote_on_local_db(snap_inject + captured_snap[0], db_path, snap_dir, [])
            self.assertEqual(res_snap.returncode, 0, res_snap.stderr)
            self.assertFalse(snap_fail_out["ok"])
            self.assertEqual(list(snap_dir.glob("rcc_bkp_*.db")), [])

            # F) restore_server_db: чужой бэкап и битый SQLite отклоняются до SCP/stop; валидный восстанавливает с удалением -wal/-shm
            other_folder = bkp_root / "198_51_100_99_20261201"
            other_folder.mkdir(parents=True)
            (other_folder / "x-ui.db").write_bytes(db_path.read_bytes())
            res_other = vps_ops.restore_server_db(srv, other_folder.name, bkp_root)
            self.assertFalse(res_other["ok"])

            own_bad_folder = bkp_root / "203_0_113_10_20261201_bad"
            own_bad_folder.mkdir(parents=True)
            (own_bad_folder / "x-ui.db").write_bytes(b"NOT_SQLITE")
            res_corrupt = vps_ops.restore_server_db(srv, own_bad_folder.name, bkp_root)
            self.assertFalse(res_corrupt["ok"])

            own_ok_folder = bkp_root / "203_0_113_10_20261201_ok"
            own_ok_folder.mkdir(parents=True)
            (own_ok_folder / "x-ui.db").write_bytes(db_path.read_bytes())
            target_db = td_path / "target_xui.db"
            self._create_sample_xui_db(target_db, wal=False)
            wal_file = Path(str(target_db) + "-wal")
            shm_file = Path(str(target_db) + "-shm")
            wal_file.write_bytes(b"stale-wal")
            shm_file.write_bytes(b"stale-shm")
            uploaded_tmp = td_path / "uploaded_restore.db"

            def _fake_restore_scp(cmd, **kw):
                uploaded_tmp.write_bytes(Path(cmd[-2]).read_bytes())
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            def _fake_restore_json(profile, py_code, args=None, timeout=35):
                _, payload, calls = self._exec_remote_on_local_db(py_code, target_db, td_path, [str(uploaded_tmp)])
                self.assertIn(["systemctl", "stop"], calls)
                self.assertIn(["systemctl", "start"], calls)
                return payload

            with mock.patch("control_center.vps_ops.subprocess.run", side_effect=_fake_restore_scp), \
                 mock.patch("control_center.vps_ops._run_vps_json", side_effect=_fake_restore_json):
                res_rest = vps_ops.restore_server_db(srv, own_ok_folder.name, bkp_root)
            self.assertTrue(res_rest["ok"], res_rest)
            self.assertFalse(wal_file.exists())
            self.assertFalse(shm_file.exists())

    def test_http_keep_alive_403_port_headers_csp_and_api_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_cfg = Path(td) / "config.local.json"
            tmp_cfg.write_text(json.dumps({
                "servers": [{"id": "srv-1", "name": "Node 1", "vps_ip": "198.51.100.10", "panel_local_port": 5541, "panel_path": "/p1/"}],
                "active_server_id": "srv-1",
            }), encoding="utf-8")

            with mock.patch("control_center.config.get_local_config_path", return_value=str(tmp_cfg)):
                srv_app = web_srv.create_server(ROOT, port=_ephemeral_free_port())
                th = threading.Thread(target=srv_app.httpd.serve_forever, daemon=True)
                th.start()
                try:
                    # 1. Keep-Alive Desync: POST с неверным токеном и телом <= 2MB должен отдать Connection: close (BUG-02)
                    conn = http.client.HTTPConnection("127.0.0.1", srv_app.port, timeout=3)
                    body = b'{"region":"nl"}'
                    conn.putrequest("POST", "/api/scan")
                    conn.putheader("Host", f"127.0.0.1:{srv_app.port}")
                    conn.putheader("X-Radar-Token", "wrong-token")
                    conn.putheader("Content-Type", "application/json")
                    conn.putheader("Content-Length", str(len(body)))
                    conn.endheaders()
                    conn.send(body)
                    resp_403 = conn.getresponse()
                    self.assertEqual(resp_403.status, 403)
                    self.assertEqual((resp_403.getheader("Connection") or "").lower(), "close")
                    resp_403.read()
                    conn.close()

                    # 2. Пропуск порта в Host/Origin -> 403 (BUG-10)
                    # Используем http.client.HTTPConnection, т.к. urllib.request перезаписывает заголовок Host
                    for method, path, hdrs in (
                        ("GET", "/api/ping", {"Host": "localhost"}),
                        ("POST", "/api/scan", {"Host": f"127.0.0.1:{srv_app.port}", "Origin": "http://localhost", "X-Radar-Token": srv_app.token}),
                    ):
                        c_bad = http.client.HTTPConnection("127.0.0.1", srv_app.port, timeout=3)
                        c_bad.putrequest(method, path, skip_host=("Host" in hdrs))
                        for hk, hv in hdrs.items():
                            c_bad.putheader(hk, hv)
                        if method == "POST":
                            c_bad.putheader("Content-Length", "2")
                        c_bad.endheaders()
                        if method == "POST":
                            c_bad.send(b"{}")
                        r_bad = c_bad.getresponse()
                        self.assertEqual(r_bad.status, 403)
                        r_bad.read()
                        c_bad.close()

                    direct_open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

                    # 3. 1e308, дробные дни, fingerprint=['chrome'], 'https://' в /api/scan, null поля и пробелы в имени
                    def _post_json(path: str, payload: dict) -> tuple:
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{srv_app.port}{path}",
                            data=json.dumps(payload).encode("utf-8"),
                            headers={"X-Radar-Token": srv_app.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        try:
                            with direct_open(req, timeout=3) as r:
                                return r.status, json.loads(r.read().decode("utf-8"))
                        except urllib.error.HTTPError as exc:
                            try:
                                return exc.code, json.loads(exc.read().decode("utf-8"))
                            finally:
                                exc.close()

                    st_ovf, _ = _post_json("/api/servers/client-limits", {"id": "srv-1", "email": "a", "total_gb": 1e308})
                    self.assertEqual(st_ovf, 400)
                    st_frac, _ = _post_json("/api/servers/client-limits", {"id": "srv-1", "email": "a", "days_valid": 1.5})
                    self.assertEqual(st_frac, 400)
                    st_fp, _ = _post_json("/api/servers/reality-settings", {"id": "srv-1", "fingerprint": ["chrome"]})
                    self.assertEqual(st_fp, 400)
                    st_scan, _ = _post_json("/api/scan", {"domains": "https://"})
                    self.assertEqual(st_scan, 400)

                    st_null, js_null = _post_json("/api/servers", {
                        "id": "srv-1",
                        "name": "   ",
                        "vps_ip": "198.51.100.10",
                        "panel_path": None,
                        "panel_username": None,
                        "panel_password": None,
                    })
                    self.assertEqual(st_null, 200)
                    self.assertEqual(js_null["server"]["name"], "Node 1")
                    self.assertEqual(js_null["server"]["panel_path"], "/p1/")
                    self.assertEqual(js_null["server"]["panel_username"], "")
                    self.assertEqual(js_null["server"]["panel_password"], "")

                    handler_cls = web_srv._make_handler(srv_app)
                    self.assertEqual(handler_cls.timeout, 15)

                    _post_json("/api/shutdown", {})
                    th.join(timeout=3)
                finally:
                    if srv_app.httpd:
                        srv_app.httpd.server_close()

    def test_sentinel_scanner_tunnel_app_and_ui_contracts(self) -> None:
        # 1. VpsSentinel.check_local_panel_tunnel при owner_state == "other" -> (False, 0) (BUG-11)
        sen = sent_mod.VpsSentinel(vps_ip="203.0.113.10", panel_port=5541)
        with mock.patch.object(sen, "check_tcp_port", return_value=(True, 1.0)), \
             mock.patch("control_center.sentinel.TunnelManager._inspect_port_owner", return_value=("other", "198.51.100.99")), \
             mock.patch("urllib.request.OpenerDirector.open") as m_open:
            ok_other, code_other = sen.check_local_panel_tunnel()
        self.assertFalse(ok_other)
        self.assertEqual(code_other, 0)
        m_open.assert_not_called()

        # 2. RealityScanner: HTTP 502/404 не PERFECT, CSP с cloudflare не банит как CDN, AF_INET gaierror -> AF_UNSPEC (BUG-09)
        sc = sc_mod.RealityScanner(timeout=2.0)
        res_502 = sc_mod.DonorScanResult(
            domain="bad502.example", supports_tls13=True, tls_version="TLSv1.3",
            supports_h2=True, alpn_selected="h2", is_cdn=False, http_checked=True, http_status=502, total_rtt_ms=20.0,
        )
        sc._calculate_score(res_502)
        self.assertEqual(res_502.grade, "UNUSABLE")
        self.assertLess(res_502.score, 60)

        res_404 = sc_mod.DonorScanResult(
            domain="notfound404.example", supports_tls13=True, tls_version="TLSv1.3",
            supports_h2=True, alpn_selected="h2", is_cdn=False, http_checked=True, http_status=404, total_rtt_ms=20.0,
        )
        sc._calculate_score(res_404)
        self.assertNotEqual(res_404.grade, "PERFECT")

        is_cdn_csp, _ = sc._detect_cdn_from_headers(
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Security-Policy: script-src https://cdnjs.cloudflare.com\r\n\r\n"
        )
        self.assertFalse(is_cdn_csp)
        is_cdn_real, prov = sc._detect_cdn_from_headers("HTTP/1.1 200 OK\r\nCF-RAY: 12345-AMS\r\nServer: cloudflare\r\n\r\n")
        self.assertTrue(is_cdn_real)
        self.assertEqual(prov, "Cloudflare")

        def _fake_getaddr(host, port, family=0, type=0):
            if family == socket.AF_INET:
                raise socket.gaierror("No A record")
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", 443, 0, 0))]

        with mock.patch("socket.getaddrinfo", side_effect=_fake_getaddr), \
             mock.patch("socket.create_connection", side_effect=OSError("stop after dns")):
            res_v6 = sc.check_single_domain("ipv6only.example")
        self.assertEqual(res_v6.ip, "2001:db8::10")

        # 3. TunnelManager: macOS ps -axo, сетевой отказ != NEEDS_PASSWORD, BUG-19 shutil.which на Linux
        tm_mac = tun_mod.TunnelManager(vps_ip="203.0.113.10", panel_port=5541)
        with mock.patch("control_center.tunnel.os.name", "posix"), \
             mock.patch("control_center.tunnel.sys.platform", "darwin"), \
             mock.patch("control_center.tunnel.subprocess.run", return_value=subprocess.CompletedProcess(["ps"], 0, stdout="4321 ssh -N -L 5541:127.0.0.1:5541 root@203.0.113.10\n", stderr="")) as m_ps:
            ok_ps, procs_ps = tm_mac._list_matching_ssh_processes()
        self.assertTrue(ok_ps)
        self.assertEqual(procs_ps[0][0], 4321)
        self.assertEqual(m_ps.call_args[0][0][0], "ps")

        class _FakeDeadProc:
            def __init__(self, stderr_file, text_bytes):
                stderr_file.write(text_bytes)
                stderr_file.flush()

            def poll(self):
                return 255

            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 255

        with mock.patch.object(tm_mac, "_inspect_port_owner", return_value=("free", None)), \
             mock.patch.object(tm_mac, "is_tunnel_active", return_value=False), \
             mock.patch("control_center.tunnel.subprocess.Popen", side_effect=lambda *a, **kw: _FakeDeadProc(kw["stderr"], b"ssh: connect to host 203.0.113.10 port 22: Connection timed out\n")):
            ok_tun, msg_tun = tm_mac.start_tunnel(open_browser=False)
        self.assertFalse(ok_tun)
        self.assertFalse(msg_tun.startswith("NEEDS_PASSWORD|"))

        with mock.patch("app.sys.platform", "linux"), \
             mock.patch("app.shutil.which", side_effect=lambda name: "/usr/bin/google-chrome" if name == "google-chrome" else None):
            self.assertEqual(entry_app._find_app_browser(), "/usr/bin/google-chrome")

        # 4. Контракты index.html и vps_ops.py (BUG-06, BUG-07, BUG-08, BUG-15, BUG-16, BUG-17, BUG-21)
        html_raw = (ROOT / "control_center" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("toFixed(1)", html_raw.split("function openLimitsModal")[1].split("function saveLimitsForm")[0])
        self.assertIn("dataset.origHtml", html_raw)
        self.assertIn("dataset.lockCount", html_raw)
        self.assertIn("minmax(0, 1fr)", html_raw)
        self.assertIn("modal-footer", html_raw)
        self.assertIn("tunnelPendingBox", html_raw)
        self.assertIn("btn-dl-creds", html_raw)
        self.assertIn("sentinelVpnPort", html_raw)
        self.assertIn("resetActiveServerUiState", html_raw)
        self.assertIn("panel_password_hashed", html_raw)
        for marker in (
            "btnSetPanelPass",
            "btnToggleModalPass",
            "btnFixDomainStrategy",
            "btnCopyLogs",
            "btnResetClientTraffic",
            "telUpdatedBadge",
            "btn-current-policy",
            "quota-bar-fill",
            "rcc_active_tab",
        ):
            self.assertIn(marker, html_raw)

        vps_src = (ROOT / "control_center" / "vps_ops.py").read_text(encoding="utf-8")
        self.assertIn("Start-Sleep -Seconds 2", vps_src)
        self.assertIn("journalctl stderr", vps_src)

    def test_3xui_v3_clients_sync_and_unique_ruletag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_path = td_path / "x-ui-v3.db"
            self._create_sample_xui_db(db_path, wal=False)

            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    """
                    CREATE TABLE clients (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL UNIQUE,
                        sub_id TEXT NOT NULL,
                        uuid TEXT NOT NULL,
                        password TEXT NOT NULL,
                        auth TEXT NOT NULL,
                        flow TEXT NOT NULL,
                        security TEXT NOT NULL,
                        reverse TEXT NOT NULL,
                        wg_devices TEXT,
                        wg_device_limit INTEGER DEFAULT 0,
                        wg_private_key TEXT NOT NULL,
                        wg_public_key TEXT NOT NULL,
                        wg_allowed_ips TEXT NOT NULL,
                        wg_pre_shared_key TEXT NOT NULL,
                        wg_keep_alive INTEGER DEFAULT 0,
                        wg_keep_alive_range TEXT DEFAULT '',
                        wg_forwarded_ports TEXT NOT NULL,
                        secret TEXT NOT NULL,
                        ad_tag TEXT DEFAULT '',
                        limit_ip INTEGER NOT NULL,
                        limit_hwid INTEGER DEFAULT 0,
                        total_gb INTEGER NOT NULL,
                        expiry_time INTEGER NOT NULL,
                        enable NUMERIC DEFAULT 1,
                        tg_id INTEGER NOT NULL,
                        group_name TEXT DEFAULT '',
                        comment TEXT NOT NULL,
                        reset INTEGER DEFAULT 0,
                        reset_day INTEGER DEFAULT 0,
                        reset_weekday INTEGER DEFAULT 0,
                        reset_max INTEGER DEFAULT 0,
                        traffic_reset TEXT DEFAULT 'never',
                        traffic_reset_day INTEGER DEFAULT 1,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL,
                        sync_orphaned_at INTEGER DEFAULT 0,
                        sync_orphaned_by INTEGER DEFAULT 0
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE client_inbounds (
                        client_id INTEGER NOT NULL,
                        inbound_id INTEGER NOT NULL,
                        flow_override TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        PRIMARY KEY (client_id, inbound_id)
                    )
                    """
                )
                # Потерянный в v3 клиент moon-test: есть в inbounds.settings, но отсутствует в clients/client_inbounds
                inb2_settings = json.loads(conn.execute("SELECT settings FROM inbounds WHERE id=2").fetchone()[0])
                inb2_settings["clients"].append({
                    "id": "uuid-moon-test",
                    "email": "moon-test",
                    "flow": "xtls-rprx-vision",
                    "enable": True,
                    "limitIp": 0,
                    "totalGB": 0,
                    "expiryTime": 0,
                    "subId": "submoon1234",
                    "reset": 0,
                })
                conn.execute("UPDATE inbounds SET settings=? WHERE id=2", (json.dumps(inb2_settings),))
                # Существующий в v3 клиент egor с привязкой к inbound 2 и inbound 1
                conn.execute(
                    "INSERT INTO clients (email, sub_id, uuid, password, auth, flow, security, reverse, wg_private_key, wg_public_key, wg_allowed_ips, wg_pre_shared_key, wg_forwarded_ports, secret, limit_ip, total_gb, expiry_time, enable, tg_id, comment, created_at, updated_at) "
                    "VALUES (?, ?, ?, '', '', 'xtls-rprx-vision', '', '', '', '', '', '', '', '', 0, 0, 0, 1, 0, 'vip', 1000, 1000)",
                    ("egor", "subegor1", "uuid-egor-v3"),
                )
                egor_cid = conn.execute("SELECT id FROM clients WHERE email='egor'").fetchone()[0]
                conn.execute("INSERT INTO client_inbounds (client_id, inbound_id, flow_override, created_at) VALUES (?, 2, '', 1000)", (egor_cid,))
                conn.execute("INSERT INTO client_inbounds (client_id, inbound_id, flow_override, created_at) VALUES (?, 1, '', 1000)", (egor_cid,))
                conn.commit()
            finally:
                conn.close()

            srv = cfg_mod.ServerProfile(id="s-v3", name="V3", vps_ip="203.0.113.20")

            def _fake_v3_json(profile, py_code, args=None, timeout=25):
                res, payload, _ = self._exec_remote_on_local_db(py_code, db_path, td_path, args or [])
                self.assertEqual(res.returncode, 0, res.stderr)
                return payload

            with mock.patch("control_center.vps_ops._run_vps_json", side_effect=_fake_v3_json), \
                 mock.patch("control_center.vps_ops.update_existing_server_fields"):
                # 1. Добавление клиента создаёт запись в clients/client_inbounds и подтягивает потерянного moon-test
                add_res = vps_ops.add_client_on_server(srv, "bob_v3")
                self.assertTrue(add_res["ok"], add_res)

                conn = sqlite3.connect(str(db_path))
                try:
                    bob_row = conn.execute("SELECT id, uuid, sub_id, enable FROM clients WHERE email='bob_v3'").fetchone()
                    self.assertIsNotNone(bob_row)
                    self.assertEqual(bob_row[1], add_res["uuid"])
                    bob_ci = conn.execute("SELECT flow_override FROM client_inbounds WHERE client_id=? AND inbound_id=2", (bob_row[0],)).fetchone()
                    self.assertEqual(bob_ci, ("xtls-rprx-vision",))
                    moon_row = conn.execute("SELECT id, uuid FROM clients WHERE email='moon-test'").fetchone()
                    self.assertIsNotNone(moon_row)
                    moon_ci = conn.execute("SELECT flow_override FROM client_inbounds WHERE client_id=? AND inbound_id=2", (moon_row[0],)).fetchone()
                    self.assertEqual(moon_ci, ("xtls-rprx-vision",))
                finally:
                    conn.close()

                # 2. Импорт видит клиента egor, привязанного через client_inbounds+clients, даже если он отсутствовал в settings JSON
                imp_res = vps_ops.import_server_state(srv)
                self.assertTrue(imp_res["ok"], imp_res)
                imp_emails = {c["email"] for c in imp_res["data"]["clients"]}
                self.assertIn("bob_v3", imp_emails)
                self.assertIn("moon-test", imp_emails)
                self.assertIn("egor", imp_emails)

                # 3. Переключение enable и обновление лимитов синхронизируются в clients
                self.assertTrue(vps_ops.toggle_client_on_server(srv, "bob_v3", False)["ok"])
                self.assertTrue(vps_ops.update_client_limits_on_server(srv, "bob_v3", total_gb=5.0, days_valid=7, limit_ip=3)["ok"])
                conn = sqlite3.connect(str(db_path))
                try:
                    en_v, tot_v, exp_v, ip_v = conn.execute(
                        "SELECT enable, total_gb, expiry_time, limit_ip FROM clients WHERE email='bob_v3'"
                    ).fetchone()
                    self.assertEqual(en_v, 0)
                    self.assertEqual(tot_v, 5 * (1024 ** 3))
                    self.assertGreater(exp_v, 0)
                    self.assertEqual(ip_v, 3)
                finally:
                    conn.close()

                # 3.1. Клиент, живущий только в v3 clients+client_inbounds (без settings JSON), корректно блокируется/изменяется/удаляется
                dup_v3 = vps_ops.add_client_on_server(srv, "egor")
                self.assertFalse(dup_v3["ok"])
                conn = sqlite3.connect(str(db_path))
                try:
                    conn.execute(
                        "INSERT INTO clients (email, sub_id, uuid, password, auth, flow, security, reverse, wg_private_key, wg_public_key, wg_allowed_ips, wg_pre_shared_key, wg_forwarded_ports, secret, limit_ip, total_gb, expiry_time, enable, tg_id, comment, created_at, updated_at) "
                        "VALUES (?, ?, ?, '', '', 'xtls-rprx-vision', '', '', '', '', '', '', '', '', 0, 0, 0, 1, 0, '', 1000, 1000)",
                        ("only_v3_moon", "submoon3", "uuid-only-v3-moon"),
                    )
                    m_cid = conn.execute("SELECT id FROM clients WHERE email='only_v3_moon'").fetchone()[0]
                    conn.execute("INSERT INTO client_inbounds (client_id, inbound_id, flow_override, created_at) VALUES (?, 2, 'xtls-rprx-vision', 1000)", (m_cid,))
                    conn.execute("INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) VALUES (2, 1, 'only_v3_moon', 55, 66, 0, 0, 0)")
                    conn.commit()
                finally:
                    conn.close()

                self.assertTrue(vps_ops.toggle_client_on_server(srv, "only_v3_moon", False)["ok"])
                self.assertTrue(vps_ops.update_client_limits_on_server(srv, "only_v3_moon", total_gb=2.0, days_valid=3, limit_ip=1)["ok"])
                self.assertTrue(vps_ops.reset_client_traffic_on_server(srv, "only_v3_moon")["ok"])
                conn = sqlite3.connect(str(db_path))
                try:
                    m_en, m_tot, m_ip = conn.execute("SELECT enable, total_gb, limit_ip FROM clients WHERE email='only_v3_moon'").fetchone()
                    self.assertEqual((m_en, m_tot, m_ip), (0, 2 * (1024 ** 3), 1))
                    m_up, m_dn = conn.execute("SELECT up, down FROM client_traffics WHERE email='only_v3_moon'").fetchone()
                    self.assertEqual((m_up, m_dn), (0, 0))
                finally:
                    conn.close()
                self.assertTrue(vps_ops.remove_client_on_server(srv, "only_v3_moon")["ok"])
                conn = sqlite3.connect(str(db_path))
                try:
                    self.assertIsNone(conn.execute("SELECT id FROM clients WHERE email='only_v3_moon'").fetchone())
                    self.assertIsNone(conn.execute("SELECT id FROM client_traffics WHERE email='only_v3_moon'").fetchone())
                finally:
                    conn.close()

                # 4. Удаление bob_v3 удаляет и client_inbounds, и clients; у egor сохраняется запись из-за связи с inbound 1
                self.assertTrue(vps_ops.remove_client_on_server(srv, "bob_v3")["ok"])
                conn = sqlite3.connect(str(db_path))
                try:
                    self.assertIsNone(conn.execute("SELECT id FROM clients WHERE email='bob_v3'").fetchone())
                finally:
                    conn.close()

                # 5. set_ru_policy_on_server генерирует уникальные ruleTag без дубликата для Xray v26+
                ru_on = vps_ops.set_ru_policy_on_server(srv, True)
                self.assertTrue(ru_on["ok"], ru_on)
                conn = sqlite3.connect(str(db_path))
                try:
                    xtpl = json.loads(conn.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()[0])
                    ru_tags = [r.get("ruleTag") for r in xtpl["routing"]["rules"] if r.get("ruleTag")]
                    self.assertEqual(len(ru_tags), len(set(ru_tags)))
                    self.assertIn("block russia domains", ru_tags)
                    self.assertIn("block russia", ru_tags)
                finally:
                    conn.close()

                imp_block = vps_ops.import_server_state(srv)
                self.assertEqual(imp_block["data"]["ru_policy"], "block")
                ru_off = vps_ops.set_ru_policy_on_server(srv, False)
                self.assertTrue(ru_off["ok"], ru_off)
                conn = sqlite3.connect(str(db_path))
                try:
                    xtpl_off = json.loads(conn.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()[0])
                    ru_tags_off = [r.get("ruleTag") for r in xtpl_off["routing"]["rules"] if r.get("ruleTag")]
                    self.assertNotIn("block russia", ru_tags_off)
                    self.assertNotIn("block russia domains", ru_tags_off)
                finally:
                    conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
