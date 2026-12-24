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
    "encryption", "extra", "flow", "fp", "headerType", "host", "mode", "path", "pbk",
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
    protocol: str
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
    if len(uri) > 16_384:
        raise ValueError("Вставьте одну VLESS-ссылку целиком.")
    uri = re.sub(r"\A[0-9]+\.txt\s*(?=vless\\?://)", "", uri)
    if uri.startswith("vless\\://"):
        uri = "vless://" + uri[len("vless\\://"):]
    if re.search(r"\s", uri):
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
    transport = params.get("type", "tcp")
    if transport not in {"xhttp", "tcp", "raw"} or params.get("security") != "reality":
        raise ValueError("Поддерживаются VLESS + XHTTP + REALITY и VLESS + TCP + REALITY.")
    encryption = params.get("encryption", "none")
    if params.get("flow") or (encryption != "none" and not re.fullmatch(
        r"mlkem768x25519plus\.(native|xorpub|random)\.(0rtt|1rtt)\.[A-Za-z0-9_.-]+", encryption,
    )):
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

    header = params.get("headerType") or "none"
    stream = {"security": "reality", "realitySettings": reality}
    if transport == "xhttp":
        stream.update(network="xhttp", xhttpSettings=xhttp_settings(params, header))
        transport_name = "XHTTP"
    else:
        stream.update(network="raw", rawSettings=tcp_settings(params, header))
        transport_name = "TCP с HTTP-заголовком" if header == "http" else "TCP"
    outbound = {
        "protocol": "vless",
        "settings": {
            "address": address,
            "port": port,
            "id": identifier,
            "encryption": encryption,
        },
        "streamSettings": stream,
    }
    label = unquote(url.fragment).strip()
    label = "".join(character for character in label if character.isprintable())[:120]
    return Profile(label or f"{address}:{port}", f"VLESS · {transport_name} · REALITY", uri, outbound)


def xhttp_settings(params, header):
    if header != "none":
        raise ValueError("VLESS · XHTTP · REALITY не использует TCP headerType.")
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
    return xhttp


def tcp_settings(params, header):
    if any(params.get(key) for key in ("mode", "extra", "x_padding_bytes")):
        raise ValueError("В ссылке TCP указаны параметры XHTTP.")
    if header == "none":
        if params.get("host") or params.get("path") not in (None, "", "/"):
            raise ValueError("Для параметров HTTP в TCP требуется headerType=http.")
        return {}
    if header != "http":
        raise ValueError("Для TCP поддерживаются headerType=none и headerType=http.")
    request = {"path": [params.get("path") or "/"]}
    if params.get("host"):
        request["headers"] = {"Host": params["host"].split(",")}
    return {"header": {"type": "http", "request": request}}
