# -*- coding: utf-8 -*-
"""Демонстрація email-шифратора (python email_crypto.py demo)."""
import os
import time

from email_crypto import (expand_key, aes_encrypt_block, aes_decrypt_block, cbc_encrypt,
                          personal_password, encrypt_message, decrypt_message, encrypt_bytes,
                          dh_keypair, dh_shared_key, key_fingerprint, build_email,
                          read_email, PERSONAL_DATA)

ME = "o.piskunov@gmail.com"
MATE = "petrov.timur@gmail.com"


def line(t=""):
    print("=" * 72 + ("\n" + t if t else ""))


def run():
    os.makedirs("mail", exist_ok=True)

    line("1. ПЕРЕВІРКА РЕАЛІЗАЦІЇ AES-256")
    k = bytes(range(32))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = aes_encrypt_block(pt, expand_key(k))
    print("Тестовий вектор FIPS-197 (C.3):", ct.hex(),
          "->", "збігається" if ct.hex() == "8ea2b7ca516745bfeafc49904b496089" else "ПОМИЛКА")
    print("Зворотне перетворення:", aes_decrypt_block(ct, expand_key(k)) == pt)
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding
        key, iv, data = os.urandom(32), os.urandom(16), os.urandom(1000)
        p = padding.PKCS7(128).padder()
        e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ref = e.update(p.update(data) + p.finalize()) + e.finalize()
        print("AES-256-CBC (1000 випадкових байтів) збігається з OpenSSL:",
              cbc_encrypt(data, key, iv) == ref)
    except ImportError:
        pass

    line("2. ШИФРУВАННЯ ПАРОЛЕМ З ПЕРСОНАЛЬНИХ ДАНИХ")
    pwd = personal_password()
    msg = "Зустрічаємося завтра о 15:00 біля головного корпусу ХНЕУ"
    print("Пароль:", pwd, "-> ключ = PBKDF2-HMAC-SHA256(пароль, сіль, 200 000)")
    print("Повідомлення:", msg)
    t = time.time()
    c1 = encrypt_message(msg, pwd)
    print(f"Шифротекст ({time.time() - t:.2f} с):\n  {c1}")
    c2 = encrypt_message(msg, pwd)
    print("Повторне шифрування (інші сіль та IV):\n ", c2)
    print("Розшифровано:", decrypt_message(c1, pwd))
    for title, token, key in (("Неправильний пароль", c1, "OleksandrPiskunov2005"),
                              ("Змінено 1 символ шифротексту", c1[:40] + ("A" if c1[40] != "A" else "B")
                               + c1[41:], pwd)):
        try:
            decrypt_message(token, key)
        except ValueError as e:
            print(f"{title}: {e}")

    line("3. ОБМІН КЛЮЧАМИ ДІФФІ–ГЕЛЛМАНА")
    a_priv, a_pub = dh_keypair("Піскунов Олександр 15.04.2004", "zakhyst_kharkiv")
    b_priv, b_pub = dh_keypair("Петров Тимур 02.09.2004", "secret_b")
    e_priv, e_pub = dh_keypair("Зловмисник", "eve")
    print("p – 2048-бітове просте число (група ffdhe2048, RFC 7919), g = 2")
    print("Олександр: публічний ключ A = g^a mod p, відбиток", key_fingerprint(a_pub))
    print("Тимур: публічний ключ B = g^b mod p, відбиток", key_fingerprint(b_pub))
    k_ab = dh_shared_key(a_priv, b_pub)
    k_ba = dh_shared_key(b_priv, a_pub)
    print("Ключ Олександра  K = SHA-256(B^a mod p):", k_ab.hex()[:32], "...")
    print("Ключ Тимура      K = SHA-256(A^b mod p):", k_ba.hex()[:32], "...")
    print("Ключі збігаються:", k_ab == k_ba)
    k_e = dh_shared_key(e_priv, a_pub)
    print("Зловмисник (знає A і B, але не a чи b) отримує інший ключ:", k_e != k_ab)

    line("4. НАДСИЛАННЯ ЗАШИФРОВАНОГО ЛИСТА З ВКЛАДЕННЯМ")
    attachment = "Розклад консультацій:\nПн 10:00 – ауд. 214\nЧт 14:00 – ауд. 305\n".encode()
    token = encrypt_message("Привіт! Надсилаю розклад консультацій з Захисту інформації. "
                            "Пароль від спільної папки скажу при зустрічі.", k_ab)
    raw = build_email(ME, MATE, "ЛР5: зашифрований лист", token,
                      {"rozklad.txt": encrypt_bytes(attachment, k_ab)})
    with open("mail/outgoing.eml", "w", encoding="utf-8") as f:
        f.write(raw)
    print("Лист збережено: mail/outgoing.eml. Заголовки:")
    for h in raw.split("\n\n")[0].split("\n"):
        if h.split(":")[0] in ("From", "To", "Subject", "Date", "Message-ID", "X-Encryption",
                               "Content-Type"):
            print("  " + h)
    print("Тіло:", token[:60] + "...")
    got = read_email(raw, k_ba)
    print("Тимур розшифрував:\n  Текст:", got["text"])
    for name, data in got["attachments"].items():
        print(f"  Вкладення {name}:", data.decode().replace("\n", " | "))
    try:
        read_email(raw, k_e)
    except ValueError as e:
        print("Спроба зловмисника:", e)


if __name__ == "__main__":
    run()
