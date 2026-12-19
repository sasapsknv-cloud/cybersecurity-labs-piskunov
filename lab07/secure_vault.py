# -*- coding: utf-8 -*-
"""
Лабораторна робота №7. Комплексний захист особистого проекту.
Програма «Подвійний захист»: двоетапний захист особистих файлів, що поєднує
два методи з попередніх лабораторних робіт:

  Етап 1 — ШИФРУВАННЯ (ЛР5): файл шифрується власним AES-256-CBC + HMAC-SHA256,
           ключ формується з персональних даних (PBKDF2);
  Етап 2 — СТЕГАНОГРАФІЯ (ЛР3): зашифровані дані приховуються в зображенні
           методом LSB (власна реалізація).

Додатково (ЛР4): перед шифруванням обчислюється цифровий підпис RSA, який
перевіряється після відновлення — контроль цілісності та автентичності.

Відновлення виконується у зворотному порядку: витягування з зображення →
розшифрування → перевірка підпису. Без обох ключів (пароль + стегоконтейнер)
доступ до даних неможливий.

Запуск:
  python secure_vault.py protect  secret.txt photo.png  -> stego.png + .sig
  python secure_vault.py recover  stego.png              -> відновлений файл
  python secure_vault.py demo
"""
import base64
import os
import sys

import aes_cipher as aes
import lsb_stego as lsb
import rsa_sign as rsa

# персональні дані (пароль шифрування = Ім'я + Прізвище + рік, як у ЛР5)
PERSONAL = {"name": "Oleksandr", "surname": "Piskunov", "year": "2004"}
MARKER = "ZI07"          # маркер контейнера подвійного захисту


def password() -> str:
    return PERSONAL["name"] + PERSONAL["surname"] + PERSONAL["year"]


# --------------------------------------------------------------------------
def protect(in_path: str, cover_path: str, out_path: str = None,
            pwd: str = None, verbose: bool = False) -> dict:
    """Етап 1: AES-шифрування -> Етап 2: приховування в зображенні."""
    pwd = pwd or password()
    out_path = out_path or "stego_" + os.path.basename(cover_path)
    data = open(in_path, "rb").read()

    # Додатково (ЛР4): цифровий підпис RSA відкритого файлу (контроль цілісності)
    priv, _ = rsa.generate_keys(rsa.personal_seed())
    digest = rsa.file_hash(in_path)
    sig = rsa.sign_file(in_path, priv)["signature"]

    # Етап 1 — шифрування (повертає рядок Base64: ZI05|сіль|IV|шифротекст|HMAC)
    token = aes.encrypt_bytes(data, pwd.encode())
    # пакет: маркер | ім'я файлу | підпис | зашифровані дані
    payload = MARKER + "|" + os.path.basename(in_path) + "|" + sig + "|" + token

    # Етап 2 — приховування пакета в зображенні (LSB)
    info = lsb.hide_message(cover_path, out_path, payload)

    if verbose:
        print(f"  Етап 1 (AES): {len(data)} Б -> {len(token)} символів Base64")
        print(f"  Етап 2 (LSB): приховано {len(payload)} символів у {out_path}")
        print(f"                використано {info['used_pixels']} пікселів із "
              f"місткості {info['capacity']} Б")
    return {"stego": out_path, "orig_bytes": len(data), "payload": len(payload)}


def recover(stego_path: str, out_dir: str = ".", pwd: str = None,
            verbose: bool = False) -> dict:
    """Зворотний процес: витягування з зображення -> розшифрування."""
    pwd = pwd or password()
    # Етап 2 (зворотний) — витягування пакета
    payload = lsb.extract_message(stego_path)
    if not payload.startswith(MARKER + "|"):
        raise ValueError("контейнер не містить даних подвійного захисту")
    _, filename, sig, token = payload.split("|", 3)
    # Етап 1 (зворотний) — розшифрування
    data = aes.decrypt_bytes(token, pwd.encode())
    out_path = os.path.join(out_dir, "recovered_" + filename)
    with open(out_path, "wb") as f:
        f.write(data)
    # Додатково (ЛР4): перевірка цифрового підпису відновленого файлу
    _, pub = rsa.generate_keys(rsa.personal_seed())
    sig_obj = {"hash": "sha256", "signature": sig, "digest": ""}
    valid = rsa.verify_file(out_path, sig_obj, pub)["valid"]
    if verbose:
        print(f"  Витягнуто пакет: {len(payload)} символів")
        print(f"  Розшифровано: {len(data)} Б -> {out_path}")
        print(f"  Перевірка підпису RSA: {'ДІЙСНИЙ' if valid else 'ПІДРОБЛЕНИЙ'}")
    return {"file": out_path, "bytes": len(data), "name": filename, "valid": valid}


# --------------------------------------------------------------------------
def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd = sys.argv[1]
    if cmd == "protect":
        out = sys.argv[4] if len(sys.argv) > 4 else None
        r = protect(sys.argv[2], sys.argv[3], out, verbose=True)
        print("Готово:", r["stego"])
    elif cmd == "recover":
        r = recover(sys.argv[2], verbose=True)
        print("Відновлено:", r["file"])
    elif cmd == "demo":
        import demo
        demo.run()


if __name__ == "__main__":
    main()
