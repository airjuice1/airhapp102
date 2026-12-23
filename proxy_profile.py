import base64
import binascii
import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit
from uuid import UUID


LOCAL_HOST = "127.0.0.1"
LOCAL_PORT = 17890
SUPPORTED_PARAMETERS = {
    "encryption", "extra", "flow", "fp", "host", "mode", "path", "pbk",
    "pqv", "security", "sid", "sni", "spx", "support-x25519mlkem768", "type",
    "x_padding_bytes",
}


def validate_key(value, size, name):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError(f"Неверный формат {name}.")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), "-_", validate=True)
    except binascii.Error:
        raise ValueError(f"Неверный формат {name}.") from None
    if len(decoded) != size:
        raise ValueError(f"Неверная длина {name}.")


@dataclass(frozen=True)
class Profile:
    label: str
    uri: str = field(repr=False)
    outbound: dict = field(repr=False)

    def config(self, port=LOCAL_PORT):
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": LOCAL_HOST,
                "port": port,
                "protocol": "http",
                "settings": {},
            }],
            "outbounds": [self.outbound],
        }


def parse_profile(value):
    uri = value.strip()
    if uri.startswith("vless\\://"):
        uri = "vless://" + uri[len("vless\\://"):]
    if len(uri) > 16_384 or re.search(r"\s", uri):
        raise ValueError("Вставьте одну VLESS-ссылку целиком.")

    try:
        url = urlsplit(uri)
        address = url.hostname
        port = url.port
        identifier = str(UUID(unquote(url.username or "")))
        entries = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True,
                            errors="strict", max_num_fields=32)
    except ValueError:
        raise ValueError("Проверьте адрес, порт, UUID и параметры VLESS-ссылки.") from None
    if (url.scheme != "vless" or not address or not port or url.password is not None
            or url.path):
        raise ValueError("Ожидается VLESS-ссылка с адресом сервера и портом.")
    try:
        ipaddress.ip_address(address)
    except ValueError:
        if not re.fullmatch(r"[a-zA-Z0-9.-]+", address):
            raise ValueError("Неверный адрес сервера.") from None

    params = dict(entries)
    if len(params) != len(entries):
        raise ValueError("В ссылке повторяются параметры.")
    if params.keys() - SUPPORTED_PARAMETERS:
        raise ValueError("В ссылке есть неподдерживаемые параметры.")
    if (params.get("type"), params.get("security")) != ("xhttp", "reality"):
        raise ValueError("Поддерживается профиль VLESS + XHTTP + REALITY.")
    if params.get("encryption", "none") != "none" or params.get("flow"):
        raise ValueError("Этот вариант шифрования или flow VLESS не поддерживается.")

    fingerprint = params.get("fp", "chrome")
    # Xray gets the hybrid TLS key share from its uTLS fingerprint.
    hybrid = params.get("support-x25519mlkem768", "true")
    if hybrid != "true" or fingerprint not in {"chrome", "firefox", "safari"}:
        raise ValueError("Для REALITY выберите профиль Chrome, Firefox или Safari с ML-KEM.")

    password = params.get("pbk", "")
    validate_key(password, 32, "ключа REALITY")
    short_id = params.get("sid", "")
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", short_id):
        raise ValueError("Неверный короткий идентификатор REALITY.")
    reality = {
        "fingerprint": fingerprint,
        "serverName": params.get("sni") or address,
        "password": password,
        "shortId": short_id,
    }
    if params.get("pqv"):
        validate_key(params["pqv"], 1952, "ключа ML-DSA-65")
        reality["mldsa65Verify"] = params["pqv"]
    if params.get("spx"):
        reality["spiderX"] = params["spx"]

    try:
        extra = json.loads(params.get("extra") or "{}")
    except ValueError:
        raise ValueError("Параметр XHTTP extra должен содержать JSON.") from None
    if not isinstance(extra, dict) or extra.keys() - {"mode", "xPaddingBytes"}:
        raise ValueError("В XHTTP extra поддерживаются mode и xPaddingBytes.")
    mode = extra.get("mode", params.get("mode", "auto"))
    if mode not in ("auto", "stream-one", "stream-up", "packet-up"):
        raise ValueError("Неверный режим XHTTP.")
    if "mode" in params and params["mode"] != mode:
        raise ValueError("В ссылке указаны разные режимы XHTTP.")
    xhttp = {"mode": mode, "path": params.get("path") or "/"}
    if params.get("host"):
        xhttp["host"] = params["host"]
    padding = extra.get("xPaddingBytes", params.get("x_padding_bytes"))
    if padding is not None:
        if not isinstance(padding, str) or not re.fullmatch(r"[0-9]{1,8}-[0-9]{1,8}", padding):
            raise ValueError("Неверный диапазон заполнения XHTTP.")
        if "x_padding_bytes" in params and params["x_padding_bytes"] != padding:
            raise ValueError("В ссылке указаны разные диапазоны заполнения XHTTP.")
        low, high = map(int, padding.split("-"))
        if low > high or (low == 0 and high != 0):
            raise ValueError("Неверный порядок границ заполнения XHTTP.")
        xhttp["xPaddingBytes"] = padding

    outbound = {
        "protocol": "vless",
        "settings": {
            "address": address,
            "port": port,
            "id": identifier,
            "encryption": "none",
        },
        "streamSettings": {
            "network": "xhttp",
            "security": "reality",
            "xhttpSettings": xhttp,
            "realitySettings": reality,
        },
    }
    label = unquote(url.fragment).strip()
    label = "".join(character for character in label if character.isprintable())[:120]
    return Profile(label or f"{address}:{port}", uri, outbound)
