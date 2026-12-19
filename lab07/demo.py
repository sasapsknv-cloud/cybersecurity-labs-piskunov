# -*- coding: utf-8 -*-
"""Демонстрація двоетапного захисту (python secure_vault.py demo)."""
import os
import shutil

from PIL import Image

import aes_cipher as aes
import lsb_stego as lsb
from secure_vault import protect, recover, password, PERSONAL, MARKER


def line(t=""):
    print("=" * 72 + ("\n" + t if t else ""))


def run():
    os.makedirs("data", exist_ok=True)
    os.makedirs("results", exist_ok=True)
    # власний секретний файл
    secret = "data/resume_Piskunov.txt"
    with open(secret, "w", encoding="utf-8") as f:
        f.write("КОНФІДЕНЦІЙНО\n"
                "Піскунов Олександр Станіславович\n"
                "Дата народження: 15.04.2004\n"
                "Паспорт: ММ123456, ІПН: 1234567890\n"
                "Логін: piskunov, пароль від порталу: Sasha_15042004\n")
    cover = "results/cover.png"
    Image.open("data/cover.jpg").convert("RGB").save(cover)   # PNG без втрат
    stego = "results/stego.png"

    line("ЗАХИСТ ФАЙЛУ (два етапи)")
    print("Секретний файл:", secret, f"({os.path.getsize(secret)} Б)")
    print("Пароль з персональних даних:", password())
    protect(secret, cover, stego, verbose=True)

    line("ВІЗУАЛЬНЕ ПОРІВНЯННЯ")
    res = lsb.analyze(cover, stego, "results/diff.png")
    w, h = Image.open(cover).size
    print(f"  Змінено пікселів: {res['changed_pixels']} з {w * h} ({res['changed_percent']:.2f} %)")
    print(f"  Максимальна зміна каналу: {res['max_diff']}, PSNR: {res['psnr']:.1f} дБ")
    print("  Висновок: зображення візуально не відрізняється від оригіналу")

    line("ВІДНОВЛЕННЯ (правильні пароль + стегоконтейнер)")
    r = recover(stego, "results", verbose=True)
    recovered = open(r["file"], encoding="utf-8").read()
    original = open(secret, encoding="utf-8").read()
    print("  Відновлений файл збігається з оригіналом:", recovered == original)

    line("ПЕРЕВІРКА: ОБИДВА ЕТАПИ НЕОБХІДНІ")
    # 1. тільки стегоконтейнер, без пароля (неправильний пароль)
    try:
        recover(stego, "results", pwd="WrongPassword123")
    except ValueError as e:
        print("  1. Є контейнер, але пароль неправильний  ->", e)
    # 2. хтось витягнув LSB-дані, але вони зашифровані
    raw = lsb.extract_message(stego)
    enc_part = raw.split("|", 3)[3][:48]
    print("  2. Витягнуті з зображення дані зашифровані ->", enc_part, "...")
    # 3. правильний пароль, але звичайне зображення без вкладення
    try:
        recover(cover, "results")
    except ValueError as e:
        print("  3. Є пароль, але зображення без вкладення ->", e)
    # 4. підробка стегоконтейнера (зміна пікселів)
    import numpy as np
    arr = np.array(Image.open(stego))
    arr[2, 160:220, 0] ^= 1          # перевернути молодші біти частини прихованих даних
    Image.fromarray(arr).save("results/stego_tampered.png")
    try:
        recover("results/stego_tampered.png", "results")
        print("  4. Стегоконтейнер підроблено (змінено)   -> помилково відновлено")
    except Exception:
        print("  4. Стегоконтейнер підроблено (змінено)   -> дані пошкоджено, "
              "відновлення неможливе (HMAC/підпис)")

    line("ПІДСУМОК")
    print("  Для доступу до даних потрібні ОДНОЧАСНО:")
    print("   - стегоконтейнер (знати, що дані приховані саме в цьому зображенні);")
    print("   - пароль шифрування (з персональних даних власника).")
    print("  Знання лише одного з них не дає доступу до інформації.")


if __name__ == "__main__":
    run()
