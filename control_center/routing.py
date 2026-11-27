"""
Генератор автономного профиля маршрутизации для Happ (Обход РФ).
"""

import base64
import json
from typing import Tuple


def generate_happ_turbo_link() -> Tuple[str, dict]:
    """
    Генерирует компактную автономную ссылку happ://routing/add/ для обхода РФ
    без загрузки внешних .dat файлов, без FakeDNS и с российским DNS 77.88.8.8.
    """
    payload = {
        "Name": "RU Direct (Control Center)",
        "DirectIp": [
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255",
            "geoip:private",
            "geoip:ru",
        ],
        "DirectSites": [
            "domain:ru",
            "domain:su",
            "domain:xn--p1ai",
            "domain:vk.com",
            "domain:yandex.com",
        ],
        "ProxySites": [],
        "ProxyIp": [],
        "BlockSites": [],
        "BlockIp": [],
        "GlobalProxy": True,
        "RouteOrder": "block-direct-proxy",
        "DomainStrategy": "IPIfNonMatch",
        "FakeDns": False,
        "DomesticDNSIp": "77.88.8.8",
        "DomesticDNSType": "DoU",
        "RemoteDNSIp": "1.1.1.1",
        "RemoteDNSType": "DoU",
    }

    json_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    b64_str = base64.b64encode(json_str.encode("utf-8")).decode("utf-8")
    deeplink = f"happ://routing/add/{b64_str}"
    return deeplink, payload
