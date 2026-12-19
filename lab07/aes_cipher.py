# -*- coding: utf-8 -*-
"""
Лабораторна робота №5. Захищена електронна пошта.
Email-шифратор: власна реалізація симетричного алгоритму AES-256 (режим CBC)
з перевіркою цілісності HMAC-SHA256, генерацією ключів з персональних даних
та обміном ключами за протоколом Діффі–Геллмана.

Режими:
  1. Пароль: ключ = PBKDF2-HMAC-SHA256("<Ім'я><Прізвище><Рік>", сіль, 200 000 ітерацій).
  2. Обмін ключами: кожен користувач має пару DH-ключів (приватний показник
     генерується з персональних даних); спільний секрет g^(ab) mod p
     обчислюють обидві сторони, не передаючи його мережею.

Формат шифротексту (Base64):  "ZI05" | сіль(16) | IV(16) | шифротекст | HMAC(32)

Запуск:
  python email_crypto.py encrypt "текст" [--password P]
  python email_crypto.py decrypt "<base64>" [--password P]
  python email_crypto.py demo
"""

import base64
import hashlib
import hmac
import os
import sys

# ---------------------------------------------------------------------------
# Персональні дані
# ---------------------------------------------------------------------------
PERSONAL_DATA = {
    "surname": "Piskunov",
    "name": "Oleksandr",
    "birth_date": "15.04.2004",
    "email": "o.piskunov@gmail.com",
}
MAGIC = b"ZI05"
PBKDF2_ITER = 200_000

# ============================ AES-256 (FIPS-197) ===========================
def _xtime(a: int) -> int:
    """Множення на x (тобто на 2) у полі GF(2^8) за модулем x^8+x^4+x^3+x+1."""
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    """Множення двох байтів у полі GF(2^8)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _build_sbox():
    """S-блок: обернений елемент у GF(2^8) + афінне перетворення."""
    sbox = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if _gmul(x, y) == 1)
        s = inv
        for i in range(1, 5):
            s ^= ((inv << i) | (inv >> (8 - i))) & 0xFF
        sbox[x] = s ^ 0x63
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


def expand_key(key: bytes) -> list:
    """Розширення 256-бітового ключа до 15 раундових ключів (60 слів)."""
    assert len(key) == 32
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = w[i - 1][:]
        if i % 8 == 0:
            t = t[1:] + t[:1]                              # RotWord
            t = [SBOX[b] for b in t]                       # SubWord
            t[0] ^= RCON[i // 8 - 1]
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - 8], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(15)]


def _add_round_key(s, k):
    return [a ^ b for a, b in zip(s, k)]


def _shift_rows(s, inv=False):
    # стан зберігається по стовпцях: s[r + 4c]
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            src = (c + r) % 4 if not inv else (c - r) % 4
            out[r + 4 * c] = s[r + 4 * src]
    return out


def _mix_columns(s, inv=False):
    m = (2, 3, 1, 1) if not inv else (14, 11, 13, 9)
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            out.append(_gmul(col[0], m[(0 - r) % 4]) ^ _gmul(col[1], m[(1 - r) % 4]) ^
                       _gmul(col[2], m[(2 - r) % 4]) ^ _gmul(col[3], m[(3 - r) % 4]))
    return out


def aes_encrypt_block(block: bytes, rk: list) -> bytes:
    s = _add_round_key(list(block), rk[0])
    for rnd in range(1, 14):
        s = _mix_columns(_shift_rows([SBOX[b] for b in s]))
        s = _add_round_key(s, rk[rnd])
    s = _shift_rows([SBOX[b] for b in s])
    return bytes(_add_round_key(s, rk[14]))


def aes_decrypt_block(block: bytes, rk: list) -> bytes:
    s = _add_round_key(list(block), rk[14])
    for rnd in range(13, 0, -1):
        s = [INV_SBOX[b] for b in _shift_rows(s, inv=True)]
        s = _mix_columns(_add_round_key(s, rk[rnd]), inv=True)
    s = [INV_SBOX[b] for b in _shift_rows(s, inv=True)]
    return bytes(_add_round_key(s, rk[0]))


# ============================ режим CBC + PKCS#7 ===========================
def pkcs7_pad(data: bytes) -> bytes:
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes) -> bytes:
    n = data[-1]
    if not 1 <= n <= 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("некоректне доповнення")
    return data[:-n]


def cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    rk, prev, out = expand_key(key), iv, b""
    data = pkcs7_pad(data)
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))   # C_i = E(P_i xor C_{i-1})
        prev = aes_encrypt_block(block, rk)
        out += prev
    return out


def cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    rk, prev, out = expand_key(key), iv, b""
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(aes_decrypt_block(block, rk), prev))
        prev = block
    return pkcs7_unpad(out)


# ============================ ключі =========================================
def personal_password(data: dict = PERSONAL_DATA) -> str:
    """Пароль з персональних даних: Ім'я + Прізвище + рік народження."""
    return data["name"] + data["surname"] + data["birth_date"][-4:]


def derive_keys(secret: bytes, salt: bytes) -> tuple:
    """PBKDF2: 64 байти -> ключ шифрування (32) + ключ HMAC (32)."""
    km = hashlib.pbkdf2_hmac("sha256", secret, salt, PBKDF2_ITER, dklen=64)
    return km[:32], km[32:]


# Група ffdhe2048 (RFC 7919): 2048-бітове безпечне просте число, генератор g = 2
DH_P = int(
    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695"
    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a"
    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935"
    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a"
    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4"
    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61"
    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005"
    "c58ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff", 16)
DH_G = 2


def dh_keypair(personal: str, secret_word: str) -> tuple:
    """Приватний показник a = SHA-512(персональні дані + секретне слово);
    публічний ключ A = g^a mod p."""
    a = int.from_bytes(hashlib.sha512((personal + secret_word).encode()).digest(), "big")
    return a, pow(DH_G, a, DH_P)


def dh_shared_key(my_private: int, their_public: int) -> bytes:
    if not 1 < their_public < DH_P - 1:
        raise ValueError("некоректний публічний ключ")
    s = pow(their_public, my_private, DH_P)           # (g^b)^a = (g^a)^b
    return hashlib.sha256(s.to_bytes(256, "big")).digest()


def key_fingerprint(public: int) -> str:
    h = hashlib.sha256(public.to_bytes(256, "big")).hexdigest()[:20].upper()
    return " ".join(h[i:i + 4] for i in range(0, 20, 4))


# ============================ шифрування повідомлень ======================
def encrypt_bytes(data: bytes, secret: bytes) -> str:
    salt, iv = os.urandom(16), os.urandom(16)
    k_enc, k_mac = derive_keys(secret, salt)
    ct = cbc_encrypt(data, k_enc, iv)
    mac = hmac.new(k_mac, MAGIC + salt + iv + ct, hashlib.sha256).digest()  # encrypt-then-MAC
    return base64.b64encode(MAGIC + salt + iv + ct + mac).decode()


def decrypt_bytes(token: str, secret: bytes) -> bytes:
    raw = base64.b64decode(token)
    if raw[:4] != MAGIC or len(raw) < 4 + 32 + 16 + 32:
        raise ValueError("це не повідомлення email-шифратора")
    salt, iv, ct, mac = raw[4:20], raw[20:36], raw[36:-32], raw[-32:]
    k_enc, k_mac = derive_keys(secret, salt)
    if not hmac.compare_digest(mac, hmac.new(k_mac, raw[:-32], hashlib.sha256).digest()):
        raise ValueError("перевірка HMAC не пройдена: неправильний ключ або повідомлення змінено")
    return cbc_decrypt(ct, k_enc, iv)


def encrypt_message(text: str, secret) -> str:
    secret = secret.encode() if isinstance(secret, str) else secret
    return encrypt_bytes(text.encode("utf-8"), secret)


def decrypt_message(token: str, secret) -> str:
    secret = secret.encode() if isinstance(secret, str) else secret
    return decrypt_bytes(token, secret).decode("utf-8")


# ============================ лист (EML) ===================================
def build_email(sender: str, recipient: str, subject: str, token: str,
                attachments: dict = None) -> str:
    """Формує лист (RFC 5322), тіло якого – шифротекст. Вкладення також зашифровані."""
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, recipient, subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[1])
    msg["X-Encryption"] = "AES-256-CBC + HMAC-SHA256 (lab05 email_crypto)"
    msg.set_content("-----BEGIN ZI05 MESSAGE-----\n" + token +
                    "\n-----END ZI05 MESSAGE-----\n")
    for name, enc in (attachments or {}).items():
        msg.add_attachment(enc.encode(), maintype="application", subtype="octet-stream",
                           filename=name + ".zi05")
    return msg.as_string()


def read_email(raw: str, secret) -> dict:
    from email import message_from_string, policy
    msg = message_from_string(raw, policy=policy.default)
    body = msg.get_body(preferencelist=("plain",)).get_content()
    token = body.split("-----BEGIN ZI05 MESSAGE-----")[1].split("-----END")[0].strip()
    secret = secret.encode() if isinstance(secret, str) else secret
    files = {}
    for part in msg.iter_attachments():
        files[part.get_filename()[:-5]] = decrypt_bytes(part.get_content().decode()
                                                        if isinstance(part.get_content(), bytes)
                                                        else part.get_content(), secret)
    return {"from": msg["From"], "subject": msg["Subject"],
            "text": decrypt_message(token, secret), "attachments": files}


# ================================= CLI =====================================
def opt(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd = sys.argv[1]
    pwd = opt("--password", personal_password())
    if cmd == "encrypt":
        print(encrypt_message(sys.argv[2], pwd))
    elif cmd == "decrypt":
        print(decrypt_message(sys.argv[2], pwd))
    elif cmd == "demo":
        import demo
        demo.run()


if __name__ == "__main__":
    main()
