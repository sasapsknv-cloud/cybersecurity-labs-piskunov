# -*- coding: utf-8 -*-
"""Демонстрація системи цифрового підпису (python digital_signature.py demo)."""
import hashlib
import os
import shutil
import time

from digital_signature import (PERSONAL_DATA, SECRET_WORD, personal_seed, generate_keys,
                               fingerprint, save_json, load_json, sign_file, verify_file,
                               verdict, file_hash, mod_inverse)

DOCS = "documents"
OWNER = f"{PERSONAL_DATA['surname']} {PERSONAL_DATA['name']} {PERSONAL_DATA['patronymic']}"


def line(t=""):
    print("=" * 72 + ("\n" + t if t else ""))


def make_documents():
    os.makedirs(DOCS, exist_ok=True)
    txt = os.path.join(DOCS, "resume_Piskunov.txt")
    with open(txt, "w", encoding="utf-8") as f:
        f.write(f"РЕЗЮМЕ\n{OWNER}\nДата народження: {PERSONAL_DATA['birth_date']}\n"
                "Освіта: ХНЕУ ім. С. Кузнеця, спеціальність 122 «Комп'ютерні науки», 4 курс\n"
                "Навички: Python, SQL, Git, основи кібербезпеки\n")
    pdf = os.path.join(DOCS, "resume_Piskunov.pdf")
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen import canvas
    pdfmetrics.registerFont(TTFont("DejaVu", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"))
    c = canvas.Canvas(pdf, pagesize=A4)
    c.setFont("DejaVu", 12)
    c.setCreator("lab04")
    c.setProducer("lab04")
    c._doc.info.creationDate = c._doc.info.modDate = "D:20261217000000+02'00'"
    with open(txt, encoding="utf-8") as f:
        for i, row in enumerate(f.read().splitlines()):
            c.drawString(60, 780 - i * 22, row)
    c.save()
    return txt, pdf


def bits_diff(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def run():
    line("КРОК 2. ГЕНЕРАЦІЯ ПАРИ КЛЮЧІВ З ПЕРСОНАЛЬНИХ ДАНИХ")
    seed = personal_seed()
    print("Матеріал: прізвище + ім'я + дата народження + секретне слово")
    print("seed = SHA-256(...) =", seed.hex())
    t = time.time()
    priv, pub = generate_keys(seed)
    print(f"Згенеровано за {time.time() - t:.1f} с: p – {int(priv['p'], 16).bit_length()} біт, "
          f"q – {int(priv['q'], 16).bit_length()} біт, n – {pub['bits']} біт, e = {pub['e']}")
    print("n =", pub["n"][:50] + "...")
    print("Відбиток публічного ключа:", fingerprint(pub))
    save_json(priv, "private_key.json")
    save_json(pub, "public_key.json")
    print("Збережено: private_key.json, public_key.json")
    _, pub2 = generate_keys(personal_seed())
    print("Повторна генерація з тих самих даних дає той самий ключ:", pub2["n"] == pub["n"])
    _, pub3 = generate_keys(personal_seed(secret="qwerty"))
    print("Інше секретне слово -> інший ключ:", pub3["n"] != pub["n"])

    line("КРОК 3. ПІДПИСАННЯ ВЛАСНИХ ДОКУМЕНТІВ")
    txt, pdf = make_documents()
    for path, algo in ((txt, "sha256"), (pdf, "sha3_256")):
        sig = sign_file(path, priv, algo)
        save_json(sig, path + ".sig")
        print(f"{os.path.basename(path)}: {algo} = {sig['digest'][:32]}...")
        print(f"   підпис ({len(sig['signature']) // 2} байт): {sig['signature'][:48]}...")
    for path in (txt, pdf):
        res = verify_file(path, load_json(path + ".sig"), pub)
        print(f"Перевірка {os.path.basename(path)}: {verdict(res)}")

    # перехресна перевірка стандартною бібліотекою cryptography (сумісність з PKCS#1)
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        key = rsa.RSAPublicNumbers(pub["e"], int(pub["n"], 16)).public_key()
        with open(txt, "rb") as f:
            key.verify(bytes.fromhex(load_json(txt + ".sig")["signature"]), f.read(),
                       padding.PKCS1v15(), hashes.SHA256())
        print("Бібліотека cryptography (OpenSSL) також підтверджує підпис: ДІЙСНИЙ")
    except ImportError:
        pass

    line("КРОК 4. ТЕСТУВАННЯ ПІДРОБКИ")
    tests = os.path.join(DOCS, "tests")
    os.makedirs(tests, exist_ok=True)
    good_sig = load_json(txt + ".sig")
    original_hash = file_hash(txt).hex()

    def test(title, path, sig):
        res = verify_file(path, sig, pub)
        print(f"{title}\n   -> {verdict(res)}")
        if res["current_hash"] != original_hash:
            print(f"   хеш файлу: {res['current_hash'][:32]}... "
                  f"(змінено {bits_diff(res['current_hash'], original_hash)} з 256 бітів)")
        return res["valid"]

    # 4.1 зміна одного символу
    t1 = os.path.join(tests, "resume_changed_year.txt")
    with open(txt, encoding="utf-8") as f:
        content = f.read()
    with open(t1, "w", encoding="utf-8") as f:
        f.write(content.replace("2004", "2005"))
    test("4.1 Змінено один символ (2004 -> 2005)", t1, good_sig)
    # 4.2 додано пробіл
    t2 = os.path.join(tests, "resume_space.txt")
    with open(t2, "w", encoding="utf-8") as f:
        f.write(content + " ")
    test("4.2 Додано один пробіл у кінці файлу", t2, good_sig)
    # 4.3 зловмисник підписує змінений документ власним ключем
    fake_priv, _ = generate_keys(personal_seed(secret="qwerty"))
    fake_sig = sign_file(t1, fake_priv)
    fake_sig["signer"] = OWNER
    test("4.3 Змінений документ підписано ключем зловмисника (без приватного ключа власника)",
         t1, fake_sig)
    # 4.4 змінено один біт підпису
    s = int(good_sig["signature"], 16) ^ 1
    bad = dict(good_sig, signature=format(s, "0512x"))
    test("4.4 У підписі змінено один біт", txt, bad)
    # 4.5 підпис від іншого документа
    test("4.5 До PDF застосовано підпис від TXT", pdf, dict(good_sig))
    # 4.6 оригінал
    test("4.6 Оригінальний документ з оригінальним підписом", txt, good_sig)

    line("ДОДАТКОВО. СПРОЩЕНА СХЕМА З МЕТОДИЧКИ (public = private*7 mod 1000007)")
    m = 1000007
    s_priv = int.from_bytes(hashlib.sha256(
        (PERSONAL_DATA["surname"] + PERSONAL_DATA["birth_date"].replace(".", "") +
         SECRET_WORD).encode()).digest(), "big") % m
    s_pub = s_priv * 7 % m
    print(f"Приватний ключ: {s_priv}, публічний ключ: {s_pub}")
    recovered = s_pub * mod_inverse(7, m) % m
    print(f"Зловмисник обчислює private = public * 7^-1 mod {m} = {recovered}"
          f" -> {'ключ відновлено, підпис можна підробити' if recovered == s_priv else 'не вдалося'}")
    print(f"Для RSA аналогічна задача вимагає розкласти n ({pub['bits']} біт) на множники.")


if __name__ == "__main__":
    run()
