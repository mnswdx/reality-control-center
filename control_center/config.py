"""
Модуль конфигурации Reality Control Center.
Содержит настройки по умолчанию, строгую валидацию профилей,
потокобезопасную загрузку/атомарное сохранение локального конфига
и списки региональных доноров: Нидерланды (NL), Финляндия (FI), Литва (LT), Европа (EU).
"""

from dataclasses import InitVar, asdict, dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

# Безопасные обезличенные значения по умолчанию для публичного репозитория GitHub
DEFAULT_VPS_IP = "127.0.0.1"
DEFAULT_VPS_PORT = 443
DEFAULT_SSH_PORT = 22
DEFAULT_PANEL_LOCAL_PORT = 5541
DEFAULT_PANEL_PATH = "/secret-path/"
DEFAULT_ACTIVE_DONOR = "www.uva.nl"

_CONFIG_LOCK = threading.RLock()
_LEGACY_FLAT_KEYS = (
    "vps_ip",
    "vps_port",
    "ssh_port",
    "ssh_user",
    "ssh_key",
    "panel_local_port",
    "panel_path",
    "active_donor",
)
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SSH_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")


class ConfigCorruptError(ValueError):
    """Ошибка чтения или синтаксического разбора config.local.json."""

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
    cleaned = (raw_path or DEFAULT_PANEL_PATH).strip()
    if any(ch.isspace() or ch in ("\r", "\n", "\x00", "?", "#", "\\") for ch in cleaned):
        raise ValueError("Путь панели содержит недопустимые символы (пробелы, управляющие символы, ?, #, \\).")
    stripped = cleaned.strip("/")
    return f"/{stripped}/" if stripped else "/"


def validate_vps_host(raw_host: Any) -> str:
    """Проверяет, что адрес VPS — корректный IPv4/IPv6 или hostname по RFC без shell-метасимволов."""
    host = str(raw_host or "").strip()
    if host.startswith("[") and host.endswith("]") and ":" in host:
        host = host[1:-1].strip()
    if not host or len(host) > 253:
        raise ValueError("Укажите корректный IP-адрес или домен VPS.")
    if any(ch.isspace() or ch in "&|;`$><\"'\\!{}()*?[]%\r\n\x00" for ch in host):
        raise ValueError("Адрес VPS содержит недопустимые символы.")
    try:
        ip_obj = ipaddress.ip_address(host)
        return str(ip_obj)
    except ValueError:
        pass
    labels = host.rstrip(".").split(".")
    if not labels or any(not _HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError(f"Некорректный адрес VPS: {host}")
    if host.startswith("-"):
        raise ValueError(f"Некорректный адрес VPS: {host}")
    return host.lower()


def validate_ssh_user(raw_user: Any) -> str:
    """Проверяет безопасное имя пользователя SSH (без ведущих дефисов и метасимволов)."""
    user = str(raw_user or "root").strip() or "root"
    if not _SSH_USER_RE.match(user):
        raise ValueError("Недопустимое имя SSH-пользователя (допустимы латиница, цифры, _, ., -; не может начинаться с '-').")
    return user


def validate_port(raw_port: Any, default: Optional[int] = None, label: str = "порт") -> int:
    """Проверяет, что порт — целое число в диапазоне 1..65535."""
    if (raw_port is None or raw_port == "") and default is not None:
        raw_port = default
    if isinstance(raw_port, bool):
        raise ValueError(f"Некорректное значение поля '{label}'.")
    try:
        if isinstance(raw_port, float):
            if not raw_port.is_integer():
                raise ValueError
            val = int(raw_port)
        else:
            val = int(str(raw_port).strip()) if isinstance(raw_port, str) else int(raw_port)
    except (TypeError, ValueError):
        raise ValueError(f"Поле '{label}' должно быть целым числом от 1 до 65535.")
    if val < 1 or val > 65535:
        raise ValueError(f"Поле '{label}' должно быть в диапазоне от 1 до 65535 (получено {val}).")
    return val


def validate_active_donor(raw_donor: Any, default: str = DEFAULT_ACTIVE_DONOR) -> str:
    """Проверяет имя SNI-донора (регистронезависимо убирает http(s)://, отклоняет пустые, двоеточия, ведущий '-' и не-домены)."""
    if raw_donor is None:
        donor = str(default or "").strip()
        if not donor:
            raise ValueError("Домен SNI не может быть пустым.")
    elif not isinstance(raw_donor, str):
        raise ValueError("Домен SNI должен быть строкой.")
    else:
        stripped = raw_donor.strip()
        if not stripped:
            donor = str(default or "").strip()
            if not donor:
                raise ValueError("Домен SNI не может быть пустым.")
        else:
            donor = stripped

    # Регистронезависимо удаляем схему http:// или https:// и отрезаем путь, не скрывая двоеточия/порт
    donor = re.sub(r"^https?://", "", donor, flags=re.IGNORECASE)
    donor = donor.split("/")[0].strip()

    if not donor:
        raise ValueError("Домен SNI не может быть пустым.")
    if donor.startswith("-") or donor.endswith("-"):
        raise ValueError("Домен SNI не может начинаться или заканчиваться символом '-'.")
    if ":" in donor:
        raise ValueError("Домен SNI не должен содержать порт или символ ':'.")
    if any(ch.isspace() or ch in "&|;`$><\"'\\!{}()*?[]\r\n\x00" for ch in donor):
        raise ValueError("Домен SNI содержит недопустимые символы.")

    donor = donor.lower()
    if any(ord(ch) >= 128 for ch in donor):
        if donor.endswith(".") or ".." in donor:
            raise ValueError("Некорректный формат домена SNI.")
        try:
            donor = donor.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Некорректный формат домена SNI.") from exc
    if len(donor) > 253 or ".." in donor or donor.endswith("."):
        raise ValueError("Некорректный формат домена SNI.")
    labels = donor.split(".")
    if len(labels) < 2 or not all(_HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError("Домен SNI должен быть корректным доменным именем (например, www.uva.nl).")
    if labels[-1].isdigit():
        raise ValueError("Домен SNI не должен быть IP-адресом.")
    return donor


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
    ads_policy: str = "unknown"

    def __post_init__(self) -> None:
        self.id = str(self.id if self.id is not None else "").strip()
        if not self.id:
            raise ValueError("Идентификатор сервера не может быть пустым.")
        self.vps_ip = validate_vps_host(self.vps_ip)
        self.vps_port = validate_port(self.vps_port, DEFAULT_VPS_PORT, "vps_port")
        self.ssh_port = validate_port(self.ssh_port, DEFAULT_SSH_PORT, "ssh_port")
        self.panel_local_port = validate_port(self.panel_local_port, DEFAULT_PANEL_LOCAL_PORT, "panel_local_port")
        self.panel_path = normalize_panel_path(self.panel_path)
        self.ssh_user = validate_ssh_user(self.ssh_user)
        self.active_donor = validate_active_donor(self.active_donor, DEFAULT_ACTIVE_DONOR)
        if self.ssh_key is not None:
            cleaned_key = str(self.ssh_key).strip()
            if any(ch in cleaned_key for ch in ("\r", "\n", "\x00")):
                raise ValueError("Путь к SSH-ключу содержит недопустимые символы.")
            self.ssh_key = cleaned_key or None
        self.name = str(self.name or self.vps_ip).strip() or self.vps_ip

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ServerProfile":
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in valid_fields}
        if not filtered.get("id"):
            safe_ip = re.sub(r"[^A-Za-z0-9_-]", "-", str(filtered.get("vps_ip", "default"))).strip("-") or "default"
            filtered["id"] = f"srv-{safe_ip}"
        if not filtered.get("name"):
            filtered["name"] = str(filtered.get("vps_ip", "VPS"))
        return cls(**filtered)


def get_local_config_path() -> str:
    """Возвращает абсолютный путь к локальному конфигу config.local.json."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_dir, "config.local.json")


def _backup_corrupt_config(path: str) -> str:
    """Создаёт резервную копию повреждённого config.local.json с суффиксом .corrupt.<timestamp>."""
    src = Path(path)
    raw_bytes = b""
    try:
        raw_bytes = src.read_bytes()
    except OSError:
        pass
    if raw_bytes:
        for existing in sorted(src.parent.glob(f"{src.name}.corrupt.*")):
            try:
                if existing.is_file() and existing.read_bytes() == raw_bytes:
                    return str(existing)
            except OSError:
                continue

    ts = int(time.time())
    backup_path = src.parent / f"{src.name}.corrupt.{ts}"
    counter = 1
    while backup_path.exists():
        backup_path = src.parent / f"{src.name}.corrupt.{ts}.{counter}"
        counter += 1

    try:
        shutil.copy2(path, str(backup_path))
        if os.name != "nt":
            try:
                os.chmod(str(backup_path), 0o600)
            except OSError:
                pass
    except OSError:
        return ""
    return str(backup_path)


def _read_raw_local_config(raise_on_corrupt: bool = True) -> Dict[str, Any]:
    with _CONFIG_LOCK:
        path = get_local_config_path()
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("Корневой элемент JSON должен быть объектом.")
            return data
        except Exception as exc:
            backup_path = _backup_corrupt_config(path)
            if raise_on_corrupt:
                hint = f" Резервная копия сохранена: {os.path.basename(backup_path)}" if backup_path else ""
                raise ConfigCorruptError(
                    f"Файл конфигурации {os.path.basename(path)} повреждён ({exc}).{hint}"
                ) from exc
            return {}


def _atomic_write_json(path: str, data: Dict[str, Any]) -> bool:
    """Атомарно записывает JSON через временный файл (с правами 0o600 на POSIX) и os.replace()."""
    tmp_path = f"{path}.tmp.{threading.get_ident()}"
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if os.name != "nt":
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
            except Exception:
                raise
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        else:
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
    """Загружает список серверов из config.local.json (без воскрешения удалённого последнего сервера)."""
    with _CONFIG_LOCK:
        data = _read_raw_local_config()
        servers: List[ServerProfile] = []

        if "servers" in data and isinstance(data["servers"], list):
            for item in data["servers"]:
                if isinstance(item, dict) and item.get("vps_ip"):
                    try:
                        servers.append(ServerProfile.from_dict(item))
                    except ValueError:
                        continue
        elif "servers" not in data and data.get("vps_ip") and data.get("vps_ip") != "YOUR_VPS_IP":
            try:
                servers.append(ServerProfile.from_dict({
                    "id": "srv-default",
                    "name": data.get("vps_ip"),
                    "vps_ip": data.get("vps_ip", DEFAULT_VPS_IP),
                    "vps_port": data.get("vps_port", DEFAULT_VPS_PORT),
                    "ssh_port": data.get("ssh_port", DEFAULT_SSH_PORT),
                    "ssh_user": data.get("ssh_user", "root"),
                    "ssh_key": data.get("ssh_key"),
                    "panel_local_port": data.get("panel_local_port", DEFAULT_PANEL_LOCAL_PORT),
                    "panel_path": data.get("panel_path", DEFAULT_PANEL_PATH),
                    "active_donor": data.get("active_donor", DEFAULT_ACTIVE_DONOR),
                }))
            except ValueError:
                pass

        active_id = str(data.get("active_server_id") or "")
        if not servers:
            active_id = ""
        elif not any(s.id == active_id for s in servers):
            active_id = servers[0].id
        return servers, active_id


def save_servers(
    servers: List[ServerProfile],
    active_id: str = "",
    deleted_ids: Optional[Set[str]] = None,
) -> bool:
    """Потокобезопасно и атомарно сохраняет список серверов в config.local.json, не удаляя невалидные записи."""
    with _CONFIG_LOCK:
        data = _read_raw_local_config(raise_on_corrupt=True)
        if not servers:
            active_id = ""
        elif not any(s.id == active_id for s in servers):
            active_id = servers[0].id

        # Сохраняем записи, которые не прошли валидацию в load_servers(), чтобы не терять их молча (BUG-18)
        saved_ids = {s.id for s in servers}
        preserved_invalid: List[Any] = []
        old_list = data.get("servers")
        if isinstance(old_list, list):
            for old_item in old_list:
                if not isinstance(old_item, dict):
                    preserved_invalid.append(old_item)
                    continue
                old_id = str(old_item.get("id") or "")
                if deleted_ids and old_id in deleted_ids:
                    continue
                if old_id and old_id in saved_ids:
                    continue
                is_valid = False
                if old_item.get("vps_ip"):
                    try:
                        ServerProfile.from_dict(old_item)
                        is_valid = True
                    except ValueError:
                        is_valid = False
                if not is_valid:
                    preserved_invalid.append(old_item)

        data["servers"] = [asdict(s) for s in servers] + preserved_invalid
        data["active_server_id"] = active_id

        active = next((s for s in servers if s.id == active_id), None)
        if active:
            for k in ("vps_ip", "ssh_user", "ssh_key", "panel_path", "active_donor"):
                data[k] = getattr(active, k)
            for k in ("vps_port", "ssh_port", "panel_local_port"):
                data[k] = int(getattr(active, k))
        else:
            for k in _LEGACY_FLAT_KEYS:
                data.pop(k, None)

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


def update_existing_server_fields(
    server_id: str,
    expected_ip: Optional[str] = None,
    **fields: Any,
) -> Optional[ServerProfile]:
    """Атомарно обновляет указанные поля только у существующего профиля, не затирая параллельные правки."""
    with _CONFIG_LOCK:
        servers, active_id = load_servers()
        for idx, srv in enumerate(servers):
            if srv.id != server_id:
                continue
            if expected_ip and srv.vps_ip != expected_ip:
                return None
            raw = asdict(srv)
            for k, v in fields.items():
                if k in raw:
                    raw[k] = v
            updated = ServerProfile.from_dict(raw)
            servers[idx] = updated
            save_servers(servers, active_id)
            return updated
        return None


def select_active_server(server_id: str) -> Tuple[bool, List[ServerProfile], str]:
    """Атомарно переключает активный сервер под _CONFIG_LOCK."""
    with _CONFIG_LOCK:
        servers, active_id = load_servers()
        if not any(s.id == server_id for s in servers):
            return False, servers, active_id
        save_servers(servers, server_id)
        return True, servers, server_id


def delete_server(server_id: str) -> Tuple[List[ServerProfile], str]:
    """Удаляет сервер из config.local.json."""
    with _CONFIG_LOCK:
        servers, active_id = load_servers()
        servers = [s for s in servers if s.id != server_id]
        if active_id == server_id:
            active_id = servers[0].id if servers else ""
        save_servers(servers, active_id, deleted_ids={server_id})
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
    load_local: InitVar[bool] = True

    def __post_init__(self, load_local: bool = True):
        """Загрузка приватных настроек из config.local.json или переменных окружения."""
        if not load_local:
            return
        data = _read_raw_local_config()
        servers, active_id = load_servers()
        active = next((s for s in servers if s.id == active_id), None)

        if active:
            for k in ("vps_ip", "ssh_user", "ssh_key", "panel_path", "active_donor"):
                setattr(self, k, getattr(active, k))
            for k in ("vps_port", "ssh_port", "panel_local_port"):
                setattr(self, k, int(getattr(active, k)))
        elif data and "servers" not in data:
            for k in ("vps_ip", "ssh_user", "ssh_key", "active_donor"):
                if k in data:
                    setattr(self, k, data[k])
            for k in ("vps_port", "ssh_port", "panel_local_port"):
                if k in data:
                    setattr(self, k, int(data[k]))
            if "panel_path" in data:
                self.panel_path = normalize_panel_path(data["panel_path"])

        if isinstance(data.get("default_region"), str) and data["default_region"].strip():
            self.default_region = data["default_region"]
            self.candidates = get_candidates_by_region(self.default_region)

        env_ip = os.getenv("RADAR_VPS_IP")
        if env_ip is not None and env_ip.strip():
            self.vps_ip = validate_vps_host(env_ip)
        env_path = os.getenv("RADAR_PANEL_PATH")
        if env_path is not None and env_path.strip():
            self.panel_path = normalize_panel_path(env_path)
        env_donor = os.getenv("RADAR_DONOR")
        if env_donor is not None and env_donor.strip():
            self.active_donor = validate_active_donor(env_donor)

    def save_active_donor(self, new_donor: str) -> bool:
        """Сохраняет нового активного донора в config.local.json и обновляет состояние в памяти."""
        with _CONFIG_LOCK:
            self.active_donor = validate_active_donor(new_donor)
            servers, active_id = load_servers()
            if servers:
                matched_active = False
                for s in servers:
                    if s.id == active_id:
                        s.active_donor = self.active_donor
                        matched_active = True
                        break
                if not matched_active:
                    for s in servers:
                        if s.vps_ip == self.vps_ip:
                            s.active_donor = self.active_donor
                            break
                return save_servers(servers, active_id)

            data = _read_raw_local_config()
            data["active_donor"] = self.active_donor
            return _atomic_write_json(get_local_config_path(), data)
