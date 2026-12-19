# -*- coding: utf-8 -*-
"""
Лабораторна робота №4. Особистий цифровий підпис.
Власна реалізація цифрового підпису RSA (модульна арифметика, без готових
криптобібліотек) з ключами, що генеруються з персональних даних.

Схема:
  1. seed = SHA-256(прізвище + ім'я + дата народження + секретне слово);
  2. з seed детерміновано генеруються прості p, q (тест Міллера–Рабіна);
     n = p*q, e = 65537, d = e^-1 mod φ(n);
     приватний ключ (n, d), публічний ключ (n, e);
  3. підпис: H = hash(документ); EM = 00 01 FF..FF 00 || DigestInfo || H
     (формат PKCS#1 v1.5); s = EM^d mod n;
  4. перевірка: EM' = s^e mod n; підпис дійсний, якщо EM' == EM(хеш поточного файлу).

Запуск:
  python digital_signature.py keygen                 – згенерувати ключі
  python digital_signature.py sign  file             – підписати (file.sig)
  python digital_signature.py verify file [file.sig] – перевірити підпис
  python digital_signature.py demo                   – повна демонстрація
"""

import hashlib
import json
import os
import sys
from datetime import datetime

# ---------------------------------------------------------------------------
# Персональні дані
# ---------------------------------------------------------------------------
PERSONAL_DATA = {
    "surname": "Піскунов",
    "name": "Олександр",
    "patronymic": "Станіславович",
    "birth_date": "15.04.2004",
}
SECRET_WORD = "zakhyst_kharkiv"          # секретне слово (відоме лише власнику)
KEY_BITS = 2048

# ідентифікатори алгоритмів хешування (DigestInfo з PKCS#1)
HASHES = {
    "sha256": (hashlib.sha256, bytes.fromhex("3031300d060960864801650304020105000420")),
    "sha512": (hashlib.sha512, bytes.fromhex("3051300d060960864801650304020305000440")),
    "sha3_256": (hashlib.sha3_256, bytes.fromhex("3031300d060960864801650304020805000420")),
}


# --------------------------- модульна арифметика ---------------------------
def egcd(a: int, b: int):
    """Розширений алгоритм Евкліда: повертає (g, x, y), a*x + b*y = g."""
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def mod_inverse(a: int, m: int) -> int:
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("оберненого елемента не існує")
    return x % m


class DRBG:
    """Детермінований генератор псевдовипадкових чисел на основі SHA-256
    (лічильниковий режим). Однаковий seed -> однакові ключі."""

    def __init__(self, seed: bytes):
        self.seed, self.counter = seed, 0

    def randbits(self, bits: int) -> int:
        out = b""
        while len(out) * 8 < bits:
            out += hashlib.sha256(self.seed + self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        return int.from_bytes(out, "big") >> (len(out) * 8 - bits)


SMALL_PRIMES = [p for p in range(3, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n: int, rng: DRBG, rounds: int = 40) -> bool:
    """Тест Міллера–Рабіна."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + rng.randbits(n.bit_length() - 1) % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int, rng: DRBG, e: int = 65537) -> int:
    while True:
        # старші два біти = 1 (щоб n мав рівно 2*bits бітів), молодший = 1 (непарне)
        c = rng.randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(c, rng) and egcd(e, c - 1)[0] == 1:
            return c


# ------------------------------- ключі -------------------------------------
def personal_seed(data: dict = PERSONAL_DATA, secret: str = SECRET_WORD) -> bytes:
    material = data["surname"] + data["name"] + data["birth_date"].replace(".", "") + secret
    return hashlib.sha256(material.encode("utf-8")).digest()


def generate_keys(seed: bytes, bits: int = KEY_BITS) -> tuple:
    rng = DRBG(seed)
    e = 65537
    p = generate_prime(bits // 2, rng, e)
    q = generate_prime(bits // 2, rng, e)
    while q == p:
        q = generate_prime(bits // 2, rng, e)
    n = p * q
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    owner = f"{PERSONAL_DATA['surname']} {PERSONAL_DATA['name']} {PERSONAL_DATA['patronymic']}"
    public = {"owner": owner, "n": hex(n), "e": e, "bits": n.bit_length()}
    private = {"owner": owner, "n": hex(n), "d": hex(d), "p": hex(p), "q": hex(q)}
    return private, public


def fingerprint(public: dict) -> str:
    """Відбиток публічного ключа: перші 16 байтів SHA-256(n || e)."""
    h = hashlib.sha256(bytes.fromhex(public["n"][2:]) + public["e"].to_bytes(4, "big"))
    return " ".join(h.hexdigest()[i:i + 4].upper() for i in range(0, 32, 4))


def save_json(obj: dict, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)


def load_json(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ------------------------------- підпис ------------------------------------
def file_hash(path: str, algo: str = "sha256") -> bytes:
    h = HASHES[algo][0]()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.digest()


def encode_digest(digest: bytes, algo: str, k: int) -> int:
    """PKCS#1 v1.5: 00 01 FF...FF 00 || DigestInfo || H (довжина k байтів)."""
    t = HASHES[algo][1] + digest
    ps = b"\xff" * (k - len(t) - 3)
    return int.from_bytes(b"\x00\x01" + ps + b"\x00" + t, "big")


def sign_file(path: str, private: dict, algo: str = "sha256") -> dict:
    n, d = int(private["n"], 16), int(private["d"], 16)
    k = (n.bit_length() + 7) // 8
    digest = file_hash(path, algo)
    s = pow(encode_digest(digest, algo, k), d, n)       # s = EM^d mod n
    return {
        "file": os.path.basename(path),
        "algorithm": f"RSA-{n.bit_length()} / PKCS#1 v1.5 / {algo.upper()}",
        "hash": algo,
        "digest": digest.hex(),
        "signer": private["owner"],
        "signed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "signature": format(s, "0{}x".format(k * 2)),
    }


def verify_file(path: str, sig: dict, public: dict) -> dict:
    n, e = int(public["n"], 16), public["e"]
    k = (n.bit_length() + 7) // 8
    algo = sig["hash"]
    s = int(sig["signature"], 16)
    current = file_hash(path, algo)
    recovered = pow(s, e, n) if s < n else -1             # EM' = s^e mod n
    expected = encode_digest(current, algo, k)
    em = recovered.to_bytes(k, "big") if recovered >= 0 else b""
    tail = len(current)
    return {
        "valid": recovered == expected,
        "current_hash": current.hex(),
        "hash_from_signature": em[-tail:].hex() if em else "—",
        "hash_at_signing": sig["digest"],
    }


def verdict(res: dict) -> str:
    return "Підпис ДІЙСНИЙ" if res["valid"] else "Підпис ПІДРОБЛЕНИЙ / документ змінено"


# --------------------------------- CLI -------------------------------------
def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd = sys.argv[1]
    if cmd == "keygen":
        priv, pub = generate_keys(personal_seed())
        save_json(priv, "private_key.json")
        save_json(pub, "public_key.json")
        print("Ключі збережено. Відбиток:", fingerprint(pub))
    elif cmd == "sign":
        sig = sign_file(sys.argv[2], load_json("private_key.json"),
                        sys.argv[3] if len(sys.argv) > 3 else "sha256")
        save_json(sig, sys.argv[2] + ".sig")
        print("Підпис збережено:", sys.argv[2] + ".sig")
    elif cmd == "verify":
        sig_path = sys.argv[3] if len(sys.argv) > 3 else sys.argv[2] + ".sig"
        res = verify_file(sys.argv[2], load_json(sig_path), load_json("public_key.json"))
        print(verdict(res))
        for k, v in res.items():
            print(f"  {k}: {v}")
    elif cmd == "demo":
        import demo
        demo.run()


if __name__ == "__main__":
    main()
