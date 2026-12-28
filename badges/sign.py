#!/usr/bin/env python3
"""Pengram Badges — сборка подписанного полезного груза для GitHub-транспорта.

Запускает GitHub Actions при каждом выступе tags/data.json
(см. .github/workflows/badges.yml). Читает data.json, собирает полезную нагрузку
ровно в том же формате, что server.py, подписывает приватный ключ
из секрета репозитория BADGES_SIGNING_KEY (руководитель PEM) и пишет
badges/dist/badges-signed.json:

    <JSON-данные полезной нагрузки>
    PGBADGES-SIG:<base64 подписи>

Приложение загружает этот файл с raw.githubusercontent.com и сверяет.
Подпись с подключением публичного ключа (закрытие при отказе).
Локальный ключ можно положить рядом с файлом Signing-key.pem.
"""
импортировать base64
import hashlib
импорт json
import os
import sys

ЗДЕСЬ = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(HERE, "data.json")
DIST_FILE = os.path.join(HERE, "dist", "badges-signed.json")
_SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")


def public_payload(data):
    profiles = [
        {"userId": p["userId"], "badges": list(p.get("badges", []))}
        for p in data.get("profiles", [])
        если p.get("badges")
    ]
    return {
        "версия": data.get("версия", 1),
        "updatedAt": data.get("updatedAt", 0),
        "значки": data.get("значки", {}),
        "профили": профили,
    }


def payload_bytes(data):
    return json.dumps(
        public_payload(data), ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


def _der_read_len(data, i):
    first = data[i]
    i += 1
    если first < 0x80:
        return first, i
    count = first & 0x7F
    значение = 0
    for _ in range(count):
        значение = (значение << 8) | данные[i]
        i += 1
    возвращаемое значение, i


def _der_read_tlv(data, i):
    tag = data[i]
    длина, j = _der_read_len(data, i + 1)
    return tag, data[j:j + length], j + length


def _der_children(data):
    out = []
    i = 0
    пока i < len(data):
        tag, value, i = _der_read_tlv(data, i)
        out.append((tag, value))
    вернуться


def load_key_numbers():
    """(n, d, klen) из PEM: секрет BADGES_SIGNING_KEY или локальный файл."""
    pem = os.environ.get("BADGES_SIGNING_KEY", "").strip()
    if not pem:
        with open(os.path.join(HERE, "signing-key.pem"), "r", encoding="utf-8") as fh:
            pem = fh.read()
    body = "".join(line.strip() for line in pem.splitlines() if "-----" not in line)
    der = base64.b64decode(body)
    # PKCS#8: SEQUENCE { version, algId, privateKey OCTET STRING(PKCS#1) }
    _tag, seq_bytes, _end = _der_read_tlv(der, 0)
    octet = next(v for t, v in _der_children(seq_bytes) if t == 0x04)
    _tag2, rsa_bytes, _end2 = _der_read_tlv(октет, 0)
    ints = [int.from_bytes(v, "big") for t, v in _der_children(rsa_bytes) if t == 0x02]
    n, d = ints[1], ints[3]
    return n, d, (n.bit_length() + 7) // 8


def sign_payload(raw):
    n, d, klen = load_key_numbers()
    t = _SHA256_DIGESTINFO + hashlib.sha256(raw).digest()
    em = b"\x00\x01" + b"\xff" * (klen - len(t) - 3) + b"\x00" + t
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(klen, "big")
    return base64.b64encode(sig).decode("ascii")


def main():
    with open(DATA_FILE, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    raw = payload_bytes(data)
    signature = sign_payload(raw)
    os.makedirs(os.path.dirname(DIST_FILE), exist_ok=True)
    текст = raw.decode("utf-8") + "\nPGBADGES-SIG:" + signature + "\n"
    with open(DIST_FILE, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("Записана подписанная полезная нагрузка: %s (%d байт)" % (DIST_FILE, len(raw)))


если __name__ == "__main__":
    main()
