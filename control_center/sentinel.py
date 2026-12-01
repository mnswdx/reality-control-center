"""
Модуль мониторинга здоровья и безопасности сервера VPS (Sentinel Watchdog).
Проверяет доступность портов, эмулирует TLS handshake к ядру Xray,
валидирует реальный SSH-туннель к 3x-ui и замеряет джиттер.
"""

from dataclasses import dataclass, field
import math
import socket
import ssl
import time
from typing import List, Tuple
import urllib.error
import urllib.request

from control_center.config import (
    DEFAULT_ACTIVE_DONOR,
    DEFAULT_PANEL_LOCAL_PORT,
    DEFAULT_PANEL_PATH,
    DEFAULT_SSH_PORT,
    DEFAULT_VPS_IP,
    DEFAULT_VPS_PORT,
    normalize_panel_path,
)
from control_center.tunnel import TunnelManager


@dataclass
class SentinelReport:
    """Итоговый отчёт о состоянии сервера и туннелей."""
    vps_ip: str
    active_donor: str
    port_vpn_open: bool = False
    port_ssh_open: bool = False
    port_panel_tunnel_open: bool = False
    reality_handshake_ok: bool = False
    reality_tls_version: str = "Unknown"
    reality_cipher: str = ""
    panel_port: int = DEFAULT_PANEL_LOCAL_PORT
    panel_http_status: int = 0
    ping_samples: List[float] = field(default_factory=list)
    ping_min: float = 0.0
    ping_avg: float = 0.0
    ping_max: float = 0.0
    jitter_ms: float = 0.0
    health_status: str = "UNKNOWN"
    warnings: List[str] = field(default_factory=list)
    details: List[str] = field(default_factory=list)


class VpsSentinel:
    """Мониторинг доступности узла и эмуляция рукопожатий REALITY."""

    def __init__(
        self,
        vps_ip: str = DEFAULT_VPS_IP,
        vpn_port: int = DEFAULT_VPS_PORT,
        ssh_port: int = DEFAULT_SSH_PORT,
        panel_port: int = DEFAULT_PANEL_LOCAL_PORT,
        panel_path: str = DEFAULT_PANEL_PATH,
        active_donor: str = DEFAULT_ACTIVE_DONOR,
        timeout: float = 3.5,
    ):
        self.vps_ip = vps_ip
        self.vpn_port = int(vpn_port)
        self.ssh_port = int(ssh_port)
        self.panel_port = int(panel_port)
        self.panel_path = normalize_panel_path(panel_path)
        self.active_donor = active_donor
        self.timeout = timeout

    def check_tcp_port(self, host: str, port: int, timeout: float = 2.5) -> Tuple[bool, float]:
        """Проверяет доступность TCP порта и замеряет RTT."""
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                latency = (time.perf_counter() - t0) * 1000.0
                return True, round(latency, 2)
        except Exception:
            return False, 0.0

    def measure_jitter(self, count: int = 5) -> Tuple[List[float], float, float, float, float]:
        """Делает серию сетевых замеров для расчёта среднего RTT и джиттера."""
        samples: List[float] = []
        for idx in range(count):
            ok, lat = self.check_tcp_port(self.vps_ip, self.vpn_port, timeout=2.0)
            if ok:
                samples.append(lat)
            if idx < count - 1:
                time.sleep(0.08)

        if not samples:
            return [], 0.0, 0.0, 0.0, 0.0

        p_min = min(samples)
        p_max = max(samples)
        p_avg = sum(samples) / len(samples)

        if len(samples) > 1:
            variance = sum((x - p_avg) ** 2 for x in samples) / (len(samples) - 1)
            jitter = math.sqrt(variance)
        else:
            jitter = 0.0

        return samples, round(p_min, 2), round(p_avg, 2), round(p_max, 2), round(jitter, 2)

    def probe_reality_handshake(self) -> Tuple[bool, str, str, str]:
        """Эмулирует реальное TLS-рукопожатие клиента к порту VPS с активным SNI донора."""
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass

        try:
            with socket.create_connection((self.vps_ip, self.vpn_port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.active_donor) as sslobj:
                    ver = sslobj.version() or "Unknown"
                    cipher = sslobj.cipher()[0] if sslobj.cipher() else "Unknown"
                    return True, ver, cipher, "Успешное TLS рукопожатие с Xray"
        except Exception as e:
            return False, "None", "None", f"Сбой TLS: {e}"

    def check_local_panel_tunnel(self) -> Tuple[bool, int]:
        """Проверяет локальный SSH-туннель к панели 3x-ui (исключая сторонние не-SSH сервисы)."""
        port_open, _ = self.check_tcp_port("127.0.0.1", self.panel_port, timeout=1.0)
        if not port_open:
            return False, 0

        try:
            tm = TunnelManager(
                vps_ip=self.vps_ip,
                panel_port=self.panel_port,
                panel_path=self.panel_path,
                ssh_port=self.ssh_port,
            )
            owner_state, _ = tm._inspect_port_owner()
            if owner_state in ("foreign", "other"):
                return False, 0
        except Exception:
            pass

        url = f"http://127.0.0.1:{self.panel_port}{self.panel_path}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 Sentinel"})
            with opener.open(req, timeout=2.0) as resp:
                return True, int(resp.getcode())
        except urllib.error.HTTPError as e:
            code = int(e.code)
            try:
                e.close()
            except Exception:
                pass
            return code in (401, 403), code
        except Exception:
            return False, 0

    def run_full_diagnostic(self) -> SentinelReport:
        """Запускает полную комплексную диагностику всех узлов защиты."""
        report = SentinelReport(vps_ip=self.vps_ip, active_donor=self.active_donor, panel_port=self.panel_port)

        vpn_ok, vpn_lat = self.check_tcp_port(self.vps_ip, self.vpn_port)
        report.port_vpn_open = vpn_ok
        if vpn_ok:
            report.details.append(f"Порт {self.vpn_port} (VLESS-REALITY) доступен ({vpn_lat} мс).")
        else:
            report.warnings.append(f"Порт {self.vpn_port} недоступен! Возможно, служба Xray остановлена или заблокирована.")

        ssh_ok, ssh_lat = self.check_tcp_port(self.vps_ip, self.ssh_port)
        report.port_ssh_open = ssh_ok
        if ssh_ok:
            report.details.append(f"Порт {self.ssh_port} (SSH) открыт ({ssh_lat} мс).")
        else:
            report.warnings.append(f"Порт {self.ssh_port} недоступен! Проверьте статус SSH или блокировку в fail2ban.")

        if vpn_ok:
            r_ok, r_ver, r_cip, r_msg = self.probe_reality_handshake()
            report.reality_handshake_ok = r_ok
            report.reality_tls_version = r_ver
            report.reality_cipher = r_cip
            if r_ok:
                report.details.append(f"TLS эмуляция ({self.active_donor}): {r_ver}, шифр {r_cip}.")
                if r_ver != "TLSv1.3":
                    report.warnings.append(f"Внимание: получена версия {r_ver} вместо строгого TLS 1.3.")
            else:
                report.warnings.append(f"Рукопожатие REALITY не удалось: {r_msg}")

            samples, p_min, p_avg, p_max, jitter = self.measure_jitter()
            report.ping_samples = samples
            report.ping_min = p_min
            report.ping_avg = p_avg
            report.ping_max = p_max
            report.jitter_ms = jitter
            if samples:
                report.details.append(f"Пинг до узла: мин {p_min} / ср {p_avg} / макс {p_max} мс (джиттер {jitter} мс).")

        tun_ok, tun_code = self.check_local_panel_tunnel()
        report.port_panel_tunnel_open = tun_ok
        report.panel_http_status = tun_code
        if tun_ok:
            report.details.append(f"Локальный SSH-туннель к 3x-ui активен на 127.0.0.1:{self.panel_port} (HTTP {tun_code}).")
        elif tun_code == 404:
            report.warnings.append(f"Локальный порт {self.panel_port} вернул HTTP 404 на пути '{self.panel_path}' — проверьте секретный путь 3x-ui.")

        if (
            report.port_vpn_open
            and report.reality_handshake_ok
            and report.reality_tls_version == "TLSv1.3"
            and report.port_ssh_open
        ):
            report.health_status = "HEALTHY (OPTIMAL)" if report.jitter_ms < 15.0 else "HEALTHY (HIGH JITTER)"
        elif report.port_vpn_open:
            report.health_status = "DEGRADED"
        else:
            report.health_status = "CRITICAL (DOWN)"

        return report
