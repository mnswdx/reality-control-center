"""
Модуль сканирования и глубокого анализа доноров REALITY (SNI Radar).
Проверяет TLS 1.3, ALPN (h2/http1.1), шифры, задержку (RTT) и отсеивает CDN.
"""

import concurrent.futures
from dataclasses import dataclass
import socket
import ssl
import time
from typing import List, Optional, Tuple

from control_center.config import KNOWN_CDN_HEADERS


@dataclass
class DonorScanResult:
    """Результат детальной проверки домена на пригодность под REALITY."""
    domain: str
    ip: str = ""
    is_accessible: bool = False
    tls_version: str = "Unknown"
    supports_tls13: bool = False
    alpn_selected: Optional[str] = None
    supports_h2: bool = False
    cipher_name: str = ""
    cipher_bits: int = 0
    cert_issuer: str = ""
    cert_days_left: int = 0
    is_cdn: bool = False
    cdn_provider: str = ""
    http_checked: bool = False
    http_status: int = 0
    redirect_location: str = ""
    tcp_ping_ms: float = 0.0
    tls_handshake_ms: float = 0.0
    total_rtt_ms: float = 0.0
    score: int = 0
    grade: str = "FAIL"  # PERFECT, GOOD, RISKY, UNUSABLE
    verdict: str = ""
    error_message: str = ""
    is_ru_domain: bool = False
    scan_source: str = "local"


_BLOCKED_RU_TLDS = {
    "ru",
    "su",
    "рф",
    "xn--p1ai",
    "moscow",
    "москва",
    "xn--80adxhks",
    "tatar",
    "рус",
    "xn--p1acf",
    "дети",
    "xn--d1acj3b",
}


def is_ru_zone_domain(domain: str) -> bool:
    """Проверяет, относится ли домен к российской доменной зоне (.ru, .su, .рф и др.)."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean or "." not in clean:
        return False
    tld = clean.rsplit(".", 1)[-1]
    if tld in _BLOCKED_RU_TLDS:
        return True
    try:
        ascii_host = clean.encode("idna").decode("ascii").lower().rstrip(".")
        return ascii_host.rsplit(".", 1)[-1] in _BLOCKED_RU_TLDS
    except UnicodeError:
        return False


_TARGET_CDN_HEADERS = {
    "server",
    "via",
    "x-cdn",
    "x-served-by",
    "x-cache",
    "x-cache-hits",
    "x-proxy-cache",
}


class RealityScanner:
    """Многопоточный сканер для валидации доменов-доноров REALITY."""

    def __init__(self, timeout: float = 3.5, max_workers: int = 8):
        self.timeout = timeout
        self.max_workers = max_workers

    @staticmethod
    def _detect_cdn_from_headers(headers_text: str) -> Tuple[bool, str]:
        """Распознаёт CDN строго по целевым HTTP-заголовкам ответа (игнорируя CSP/Link и др.)."""
        parsed_headers = []
        for line in (headers_text or "").splitlines():
            if ":" not in line:
                continue
            name, val = line.split(":", 1)
            h_name = name.strip().lower()
            h_val = val.strip().lower()
            if h_name:
                parsed_headers.append((h_name, h_val))

        for h_name, h_val in parsed_headers:
            if h_name in ("cf-ray", "cf-cache-status", "cf-request-id", "cf-worker", "cf-chl-out"):
                return True, "Cloudflare"
            if h_name in ("x-amz-cf-pop", "x-amz-cf-id"):
                return True, "CloudFront"
            if h_name in ("x-vercel-id", "x-vercel-cache"):
                return True, "Vercel"
            if h_name == "x-nf-request-id":
                return True, "Netlify"
            if h_name in ("x-sucuri-id", "x-sucuri-cache"):
                return True, "Sucuri"
            if h_name in ("x-akamai-transformed", "akamai-grn", "akamai-request-bc") or h_name.startswith("x-akamai"):
                return True, "Akamai"
            if h_name in ("x-fastly-request-id", "fastly-restarts") or h_name.startswith("x-fastly"):
                return True, "Fastly"
            if h_name == "x-varnish":
                return True, "Varnish CDN"
            if h_name == "incap-ses" or (h_name == "set-cookie" and ("visid_incap" in h_val or "incap_ses" in h_val)):
                return True, "Incapsula"

            if h_name in _TARGET_CDN_HEADERS:
                if "cloudflare" in h_val:
                    return True, "Cloudflare"
                if "akamai" in h_val:
                    return True, "Akamai"
                if "fastly" in h_val or (h_name == "x-served-by" and "cache-" in h_val):
                    return True, "Fastly"
                if "incapsula" in h_val:
                    return True, "Incapsula"
                if "cloudfront" in h_val or (h_name == "server" and h_val.startswith("amazon")):
                    return True, "CloudFront"
                if "varnish" in h_val:
                    return True, "Varnish CDN"
                for sig in KNOWN_CDN_HEADERS:
                    if sig in h_val:
                        return True, sig

        return False, ""

    @staticmethod
    def _normalize_idna_host(domain: str) -> str:
        """Проверяет домен на отсутствие управляющих символов и переводит Unicode-домены в Punycode (IDNA)."""
        clean = (domain or "").strip()
        if not clean or any(ch.isspace() or ch in ("\r", "\n", "\x00") for ch in clean):
            raise ValueError("Некорректное имя домена")
        if all(ord(ch) < 128 for ch in clean):
            return clean
        return clean.encode("idna").decode("ascii")

    def _probe_http1_headers(self, ip: str, domain: str, existing_ssl: Optional[ssl.SSLSocket] = None) -> Tuple[bool, int, str, bool, str]:
        """
        Отправляет HTTP/1.1 HEAD запрос в совместимом ALPN-соединении (http/1.1),
        чтобы HTTP/2-серверы не отвечали бинарным фреймом и не скрывали CDN-заголовки.
        """
        try:
            clean_host = self._normalize_idna_host(domain)
        except (ValueError, UnicodeError):
            return False, 0, "", False, ""

        own_sock = None
        own_ssl = existing_ssl
        try:
            if own_ssl is None:
                ctx_h1 = ssl.create_default_context()
                ctx_h1.check_hostname = True
                ctx_h1.verify_mode = ssl.CERT_REQUIRED
                ctx_h1.minimum_version = ssl.TLSVersion.TLSv1_2
                try:
                    ctx_h1.set_alpn_protocols(["http/1.1"])
                except (AttributeError, NotImplementedError):
                    pass
                own_sock = socket.create_connection((ip, 443), timeout=min(self.timeout, 3.0))
                own_ssl = ctx_h1.wrap_socket(own_sock, server_hostname=clean_host)

            request_bytes = (
                f"HEAD / HTTP/1.1\r\nHost: {clean_host}\r\n"
                f"User-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            ).encode("utf-8")
            own_ssl.sendall(request_bytes)

            response_data = b""
            deadline = time.monotonic() + 2.5
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                own_ssl.settimeout(min(2.0, remaining))
                chunk = own_ssl.recv(2048)
                if not chunk:
                    break
                response_data += chunk
                if b"\r\n\r\n" in response_data or len(response_data) > 8192:
                    break

            headers_raw = response_data.decode("utf-8", errors="ignore")
            headers_block = headers_raw.split("\r\n\r\n", 1)[0]
            if "\r\n\r\n" not in headers_raw and "\n\n" in headers_raw:
                headers_block = headers_raw.split("\n\n", 1)[0]
            headers_lines = headers_block.splitlines()
            if not headers_lines or not headers_lines[0].upper().startswith("HTTP/"):
                return False, 0, "", False, ""

            status_code = 0
            parts = headers_lines[0].split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])

            redirect_loc = ""
            for h_line in headers_lines[1:]:
                if h_line.lower().startswith("location:"):
                    redirect_loc = h_line.split(":", 1)[1].strip()
                    break

            is_cdn, provider = self._detect_cdn_from_headers(headers_block.lower())
            return True, status_code, redirect_loc, is_cdn, provider
        except Exception:
            return False, 0, "", False, ""
        finally:
            if existing_ssl is None:
                if own_ssl:
                    try:
                        own_ssl.close()
                    except Exception:
                        pass
                elif own_sock:
                    try:
                        own_sock.close()
                    except Exception:
                        pass

    def check_single_domain(self, domain: str) -> DonorScanResult:
        """Проводит глубокую проверку домена: DNS, TCP RTT, TLS 1.3, ALPN h2, сертификат и HTTP/1.1 CDN-заголовки."""
        clean_domain = (domain or "").strip()
        result = DonorScanResult(domain=clean_domain)
        try:
            ascii_domain = self._normalize_idna_host(clean_domain)
        except (ValueError, UnicodeError):
            result.error_message = "Некорректное имя домена"
            result.verdict = "Некорректный домен"
            return result

        result.is_ru_domain = is_ru_zone_domain(clean_domain) or is_ru_zone_domain(ascii_domain)

        # 1. Разрешение DNS (приоритет IPv4, но не падаем до AF_UNSPEC при IPv6-only без A-записи)
        try:
            addr_info = []
            try:
                addr_info = socket.getaddrinfo(ascii_domain, 443, socket.AF_INET, socket.SOCK_STREAM)
            except socket.gaierror:
                addr_info = []
            if not addr_info:
                addr_info = socket.getaddrinfo(ascii_domain, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
            if not addr_info:
                result.error_message = "DNS: IP не найден"
                result.verdict = "Не удалось разрешить IP-адрес"
                return result
            ip = addr_info[0][4][0]
            result.ip = ip
        except Exception as e:
            result.error_message = f"DNS ошибка: {e}"
            result.verdict = "Ошибка разрешения DNS"
            return result

        # 2. Проверка TCP соединения и замер RTT
        t0 = time.perf_counter()
        sock = None
        try:
            sock = socket.create_connection((ip, 443), timeout=self.timeout)
            result.tcp_ping_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            result.is_accessible = True
        except Exception as e:
            result.error_message = f"TCP порт 443 недоступен: {e}"
            result.verdict = "Порт 443 не отвечает"
            return result

        # 3. Контекст TLS 1.2/1.3 с запросом ALPN (h2, http/1.1)
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except (AttributeError, NotImplementedError):
            pass

        # 4. TLS handshake и анализ сертификата
        tls_start = time.perf_counter()
        sslobj = None
        try:
            sslobj = ctx.wrap_socket(sock, server_hostname=ascii_domain)
            result.tls_handshake_ms = round((time.perf_counter() - tls_start) * 1000.0, 2)
            result.total_rtt_ms = round(result.tcp_ping_ms + result.tls_handshake_ms, 2)

            version = sslobj.version()
            result.tls_version = version or "Unknown"
            result.supports_tls13 = (version == "TLSv1.3")

            selected_alpn = sslobj.selected_alpn_protocol()
            result.alpn_selected = selected_alpn
            result.supports_h2 = (selected_alpn == "h2")

            cipher_info = sslobj.cipher()
            if cipher_info:
                result.cipher_name = cipher_info[0]
                result.cipher_bits = cipher_info[2]

            cert = sslobj.getpeercert()
            if cert:
                issuer_names = [
                    val
                    for field_group in cert.get("issuer", ())
                    for k, val in field_group
                    if k in ("organizationName", "commonName")
                ]
                result.cert_issuer = " / ".join(issuer_names) if issuer_names else "Unknown"

                not_after = cert.get("notAfter")
                if not_after:
                    try:
                        expire_time = ssl.cert_time_to_seconds(not_after)
                        result.cert_days_left = max(0, int((expire_time - time.time()) / 86400))
                    except Exception:
                        pass
        except ssl.SSLCertVerificationError as e:
            result.error_message = f"Ошибка сертификата: {e}"
            result.verdict = "Недействительный SSL-сертификат"
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
            return result
        except Exception as e:
            result.error_message = f"Ошибка TLS handshake: {e}"
            result.verdict = "Сбой TLS рукопожатия"
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
            return result

        # 5. Чтение HTTP/1.1 заголовков (при ALPN h2 — отдельным соединением с ALPN http/1.1)
        try:
            if result.alpn_selected == "h2":
                try:
                    sslobj.close()
                except Exception:
                    pass
                sslobj = None
                sock = None
                http_ok, status, loc, is_cdn, provider = self._probe_http1_headers(ip, ascii_domain, existing_ssl=None)
            else:
                http_ok, status, loc, is_cdn, provider = self._probe_http1_headers(ip, ascii_domain, existing_ssl=sslobj)

            result.http_checked = http_ok
            result.http_status = status
            result.redirect_location = loc
            result.is_cdn = is_cdn
            result.cdn_provider = provider
        finally:
            if sslobj:
                try:
                    sslobj.close()
                except Exception:
                    pass
            elif sock:
                try:
                    sock.close()
                except Exception:
                    pass

        # 6. Итоговый скоринг
        self._calculate_score(result)
        return result

    def _calculate_score(self, r: DonorScanResult):
        """Оценивает донор по ключевым критериям безопасности VLESS-REALITY."""
        score = 0
        reasons = []

        if r.supports_tls13:
            score += 35
            reasons.append("TLS 1.3 поддерживается")
        else:
            reasons.append("TLS 1.2 (устаревает, легче детектируется)")

        if r.supports_h2:
            score += 25
            reasons.append("HTTP/2 (h2) подтвержден")
        elif r.alpn_selected:
            score += 10
            reasons.append(f"ALPN: {r.alpn_selected}")

        # Начисляем баллы за отсутствие CDN только если HTTP-заголовки реально получены
        if r.is_cdn:
            score -= 40
            reasons.append(f"ВНИМАНИЕ: Обнаружен CDN {r.cdn_provider} (вызывает сбои REALITY)")
        elif r.http_checked or r.http_status > 0:
            score += 25
            reasons.append("Прямой сервер (не за CDN)")
        else:
            reasons.append("HTTP-ответ не получен (проверка CDN не подтверждена)")

        if r.total_rtt_ms > 0:
            if r.total_rtt_ms < 60:
                score += 15
                reasons.append(f"Отличный пинг: {r.total_rtt_ms}мс")
            elif r.total_rtt_ms < 120:
                score += 10
                reasons.append(f"Нормальный пинг: {r.total_rtt_ms}мс")
            else:
                score += 5
                reasons.append(f"Высокий пинг: {r.total_rtt_ms}мс")

        if r.http_status in (301, 302, 307, 308):
            score -= 20
            reasons.append(f"HTTP {r.http_status} редирект (желателен домен без редиректа)")
        elif r.http_status >= 500:
            score -= 45
            reasons.append(f"HTTP {r.http_status} серверная ошибка (непригоден для маскировки)")
        elif r.http_status >= 400:
            score -= 30
            reasons.append(f"HTTP {r.http_status} ошибка клиента (не подходит для идеального донора)")

        score = max(0, min(100, score))
        if r.is_ru_domain:
            r.score = 0
            r.grade = "UNUSABLE"
            r.verdict = "Непригоден для зарубежного REALITY (домен зоны РФ: риск детекта ТСПУ и сбоя fallback)"
            return

        r.score = score

        if r.is_cdn:
            r.grade = "UNUSABLE"
            r.verdict = f"Непригоден для REALITY (спрятан за CDN: {r.cdn_provider})"
        elif not r.supports_tls13:
            r.grade = "RISKY"
            r.verdict = "Рискованный (только TLS 1.2, повышенный риск детекта ТСПУ)"
        elif r.http_status >= 500:
            r.grade = "UNUSABLE"
            r.verdict = f"Непригоден для REALITY (сервер отвечает HTTP {r.http_status})"
        elif not r.http_checked and r.http_status == 0:
            r.grade = "RISKY"
            r.verdict = "Рискованный (HTTP-заголовки не получены, CDN не проверен)"
        elif score >= 85 and r.http_status not in (301, 302, 307, 308) and r.http_status < 400:
            r.grade = "PERFECT"
            r.verdict = "Идеальный донор для REALITY (TLS 1.3 + h2, прямой узел)"
        elif score >= 65:
            r.grade = "GOOD"
            if r.http_status in (301, 302, 307, 308):
                r.verdict = f"Подходит с оговоркой (редирект HTTP {r.http_status})"
            elif r.http_status >= 400:
                r.verdict = f"Подходит с оговоркой (ответ HTTP {r.http_status})"
            else:
                r.verdict = "Хороший кандидат (подходит для боевого использования)"
        else:
            r.grade = "UNUSABLE"
            r.verdict = f"Низкие показатели (HTTP {r.http_status})" if r.http_status >= 400 else "Низкие показатели стабильности"

    def scan_domain_list(self, domains: List[str]) -> List[DonorScanResult]:
        """Параллельное сканирование списка доменов в несколько потоков."""
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_domain = {executor.submit(self.check_single_domain, dom): dom for dom in domains}
            for future in concurrent.futures.as_completed(future_to_domain):
                try:
                    results.append(future.result())
                except Exception as e:
                    dom = future_to_domain[future]
                    results.append(DonorScanResult(domain=dom, error_message=str(e), verdict="Ошибка потока"))

        results.sort(key=lambda x: (-x.score, x.total_rtt_ms if x.total_rtt_ms > 0 else 999999.0))
        return results
