"""
Модуль конфигурации Reality Control Center.
Содержит настройки по умолчанию, потокобезопасную загрузку/атомарное сохранение локального конфига
и списки региональных доноров: Нидерланды (NL), Финляндия (FI), Литва (LT), Европа (EU).
"""

from dataclasses import asdict, dataclass, field
import json
import os
import threading
from typing import Any, Dict, List, Optional, Tuple

# Безопасные обезличенные значения по умолчанию для публичного репозитория GitHub
DEFAULT_VPS_IP = "127.0.0.1"
DEFAULT_VPS_PORT = 443
DEFAULT_SSH_PORT = 22
DEFAULT_PANEL_LOCAL_PORT = 5541
DEFAULT_PANEL_PATH = "/secret-path/"
DEFAULT_ACTIVE_DONOR = "www.uva.nl"

_CONFIG_LOCK = threading.RLock()

# Региональные пулы доноров для REALITY (разбиты по странам и зонам)
REGIONAL_CANDIDATES: Dict[str, List[str]] = {
    # 🇳🇱 Нидерланды: Дата-центры, точки обмена трафиком, университеты
    "nl": [
        "speedtest.serverius.net",
        "ams-ix.net",
        "leaseweb.com",
        "nl-ix.net",
        "bit.nl",
        "transip.nl",
        "i3d.net",
        "hostnet.nl",
        "ftp.nluug.nl",
        "mirror.ams1.nl.leaseweb.net",
        "nl.alpinelinux.org",
        "archlinux.mirror.wearetriple.com",
        "mirror.cj2.nl",
        "tudelft.nl",
        "uva.nl",
        "vu.nl",
        "uu.nl",
        "rug.nl",
        "tue.nl",
    ],
    # 🇫🇮 Финляндия: Научные центры, университеты, финский IXP и медиа
    "fi": [
        "csc.fi",
        "helsinki.fi",
        "aalto.fi",
        "funet.fi",
        "ficix.fi",
        "yle.fi",
        "oulu.fi",
        "tuni.fi",
        "lut.fi",
        "utu.fi",
        "jyu.fi",
        "kela.fi",
        "stat.fi",
    ],
    # 🇱🇹 Литва: Академическая сеть Litnet, университеты, точки обмена трафиком
    "lt": [
        "litnet.lt",
        "vu.lt",
        "ktu.lt",
        "vgtu.lt",
        "lrt.lt",
        "vdu.lt",
        "ku.lt",
        "litix.lt",
        "mruni.eu",
    ],
    # 🇪🇺 Общеевропейские нейтральные зеркала дистрибутивов и открытого ПО
    "eu": [
        "debian.org",
        "kernel.org",
        "videolan.org",
        "mozilla.org",
        "libreoffice.org",
        "kde.org",
        "archlinux.org",
        "alpinelinux.org",
    ],
}


def get_candidates_by_region(region: str = "nl") -> List[str]:
    """Возвращает список доменов для указанного региона ('nl', 'fi', 'lt', 'eu', 'all')."""
    region = region.lower().strip()
    if region == "all":
        all_domains: List[str] = []
        for dom_list in REGIONAL_CANDIDATES.values():
            all_domains.extend(dom_list)
        return list(dict.fromkeys(all_domains))

    if region in REGIONAL_CANDIDATES:
        return list(REGIONAL_CANDIDATES[region])

    return list(REGIONAL_CANDIDATES["nl"])


KNOWN_CDN_HEADERS = [
    "cf-ray",
    "cloudflare",
    "akamai",
    "fastly",
    "incap-ses",
    "x-amz-cf-id",
    "x-sucuri-id",
    "varnish",
]


def normalize_panel_path(raw_path: str) -> str:
    """Единообразно нормализует URL-путь панели к виду '/secret/' или '/'."""
    stripped = (raw_path or DEFAULT_PANEL_PATH).strip().strip("/")
    return f"/{stripped}/" if stripped else "/"


@dataclass
class ServerProfile:
    """Профиль отдельного VPN-сервера (VPS)."""
    id: str
    name: str
    vps_ip: str = DEFAULT_VPS_IP
    vps_port: int = DEFAULT_VPS_PORT
    ssh_port: int = DEFAULT_SSH_PORT
    ssh_user: str = "root"
    ssh_key: Optional[str] = None
    panel_local_port: int = DEFAULT_PANEL_LOCAL_PORT
    panel_path: str = DEFAULT_PANEL_PATH
    panel_username: str = ""
    panel_password: str = ""
    active_donor: str = DEFAULT_ACTIVE_DONOR
    ru_policy: str = "unknown"

    def __post_init__(self) -> None:
        self.vps_port = int(self.vps_port or DEFAULT_VPS_PORT)
        self.ssh_port = int(self.ssh_port or DEFAULT_SSH_PORT)
        self.panel_local_port = int(self.panel_local_port or DEFAULT_PANEL_LOCAL_PORT)
        self.panel_path = normalize_panel_path(self.panel_path)
        self.ssh_user = (self.ssh_user or "root").strip() or "root"
        self.active_donor = (self.active_donor or DEFAULT_ACTIVE_DONOR).strip() or DEFAULT_ACTIVE_DONOR

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ServerProfile":
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in valid_fields}
        if not filtered.get("id"):
            filtered["id"] = f"srv-{str(filtered.get('vps_ip', 'default')).replace('.', '-')}"
        if not filtered.get("name"):
            filtered["name"] = str(filtered.get("vps_ip", "VPS"))
        return cls(**filtered)


def get_local_config_path() -> str:
    """Возвращает абсолютный путь к локальному конфигу config.local.json."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_dir, "config.local.json")


def _read_raw_local_config() -> Dict[str, Any]:
    with _CONFIG_LOCK:
        path = get_local_config_path()
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}


def _atomic_write_json(path: str, data: Dict[str, Any]) -> bool:
    """Атомарно записывает JSON через временный файл и os.replace()."""
    tmp_path = f"{path}.tmp"
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, path)
        return True
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except Exception:
            pass
        return False


def load_servers() -> Tuple[List[ServerProfile], str]:
    """Загружает список серверов из config.local.json (с миграцией старого плоского формата)."""
    with _CONFIG_LOCK:
        data = _read_raw_local_config()
        servers: List[ServerProfile] = []

        if isinstance(data.get("servers"), list) and data["servers"]:
            for item in data["servers"]:
                if isinstance(item, dict) and item.get("vps_ip"):
                    servers.append(ServerProfile.from_dict(item))
        elif data.get("vps_ip") and data.get("vps_ip") != "YOUR_VPS_IP":
            servers.append(ServerProfile.from_dict({
                "id": "srv-default",
                "name": data.get("vps_ip"),
                "vps_ip": data.get("vps_ip", DEFAULT_VPS_IP),
                "vps_port": int(data.get("vps_port", DEFAULT_VPS_PORT)),
                "ssh_port": int(data.get("ssh_port", DEFAULT_SSH_PORT)),
                "ssh_user": data.get("ssh_user", "root"),
                "ssh_key": data.get("ssh_key"),
                "panel_local_port": int(data.get("panel_local_port", DEFAULT_PANEL_LOCAL_PORT)),
                "panel_path": data.get("panel_path", DEFAULT_PANEL_PATH),
                "active_donor": data.get("active_donor", DEFAULT_ACTIVE_DONOR),
            }))

        active_id = str(data.get("active_server_id") or "")
        if servers and not any(s.id == active_id for s in servers):
            active_id = servers[0].id
        return servers, active_id


def save_servers(servers: List[ServerProfile], active_id: str = "") -> bool:
    """Потокобезопасно и атомарно сохраняет список серверов в config.local.json."""
    with _CONFIG_LOCK:
        data = _read_raw_local_config()
        if servers and not any(s.id == active_id for s in servers):
            active_id = servers[0].id

        data["servers"] = [asdict(s) for s in servers]
        data["active_server_id"] = active_id

        active = next((s for s in servers if s.id == active_id), None)
        if active:
            data["vps_ip"] = active.vps_ip
            data["vps_port"] = int(active.vps_port)
            data["ssh_port"] = int(active.ssh_port)
            data["ssh_user"] = active.ssh_user
            data["ssh_key"] = active.ssh_key
            data["panel_local_port"] = int(active.panel_local_port)
            data["panel_path"] = active.panel_path
            data["active_donor"] = active.active_donor

        return _atomic_write_json(get_local_config_path(), data)


def upsert_server(profile: ServerProfile, set_active: bool = True) -> Tuple[List[ServerProfile], str]:
    """Добавляет или обновляет профиль сервера в config.local.json."""
    with _CONFIG_LOCK:
        servers, active_id = load_servers()
        replaced = False
        for idx, srv in enumerate(servers):
            if srv.id == profile.id:
                servers[idx] = profile
                replaced = True
                break
        if not replaced:
            servers.append(profile)
        if set_active or not active_id:
            active_id = profile.id
        save_servers(servers, active_id)
        return servers, active_id


def delete_server(server_id: str) -> Tuple[List[ServerProfile], str]:
    """Удаляет сервер из config.local.json."""
    with _CONFIG_LOCK:
        servers, active_id = load_servers()
        servers = [s for s in servers if s.id != server_id]
        if active_id == server_id:
            active_id = servers[0].id if servers else ""
        save_servers(servers, active_id)
        return servers, active_id


@dataclass
class RadarConfig:
    """Конфигурация сканера и мониторинга."""
    vps_ip: str = DEFAULT_VPS_IP
    vps_port: int = DEFAULT_VPS_PORT
    ssh_port: int = DEFAULT_SSH_PORT
    ssh_user: str = "root"
    ssh_key: Optional[str] = None
    panel_local_port: int = DEFAULT_PANEL_LOCAL_PORT
    panel_path: str = DEFAULT_PANEL_PATH
    active_donor: str = DEFAULT_ACTIVE_DONOR
    timeout: float = 4.0
    threads: int = 12
    default_region: str = "all"
    candidates: List[str] = field(default_factory=lambda: get_candidates_by_region("all"))

    def __post_init__(self):
        """Загрузка приватных настроек из config.local.json или переменных окружения."""
        data = _read_raw_local_config()
        servers, active_id = load_servers()
        active = next((s for s in servers if s.id == active_id), None)

        if active:
            self.vps_ip = active.vps_ip
            self.vps_port = int(active.vps_port)
            self.ssh_port = int(active.ssh_port)
            self.ssh_user = active.ssh_user
            self.ssh_key = active.ssh_key
            self.panel_local_port = int(active.panel_local_port)
            self.panel_path = active.panel_path
            self.active_donor = active.active_donor
        elif data:
            if "vps_ip" in data:
                self.vps_ip = data["vps_ip"]
            if "vps_port" in data:
                self.vps_port = int(data["vps_port"])
            if "ssh_port" in data:
                self.ssh_port = int(data["ssh_port"])
            if "ssh_user" in data:
                self.ssh_user = data["ssh_user"]
            if "ssh_key" in data:
                self.ssh_key = data["ssh_key"]
            if "panel_local_port" in data:
                self.panel_local_port = int(data["panel_local_port"])
            if "panel_path" in data:
                self.panel_path = normalize_panel_path(data["panel_path"])
            if "active_donor" in data:
                self.active_donor = data["active_donor"]

        if "default_region" in data:
            self.default_region = data["default_region"]
            self.candidates = get_candidates_by_region(self.default_region)

        self.vps_ip = os.getenv("RADAR_VPS_IP", self.vps_ip)
        self.panel_path = os.getenv("RADAR_PANEL_PATH", self.panel_path)
        self.active_donor = os.getenv("RADAR_DONOR", self.active_donor)

    def save_active_donor(self, new_donor: str) -> bool:
        """Сохраняет нового активного донора в config.local.json и обновляет состояние в памяти."""
        with _CONFIG_LOCK:
            self.active_donor = new_donor
            servers, active_id = load_servers()
            if servers:
                for s in servers:
                    if s.id == active_id or s.vps_ip == self.vps_ip:
                        s.active_donor = new_donor
                return save_servers(servers, active_id)

            data = _read_raw_local_config()
            data["active_donor"] = new_donor
            return _atomic_write_json(get_local_config_path(), data)
