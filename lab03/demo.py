# -*- coding: utf-8 -*-
"""Демонстрація роботи stego.py на власних даних (python stego.py demo)."""
import os
import shutil

import numpy as np
from PIL import Image

from stego import (hide_message, extract_message, analyze, lsb_plane, detect,
                   read_exif, clean_exif, capacity)

NAME = "Піскунов Олександр Станіславович"
BIRTH = "15.04.2004"
PASSWORD = "Piskunov15042004"         # пароль для шифрування перед приховуванням
SRC = "images/my_photo.jpg"           # власне фото (замінити на своє)
OPEN_IMAGES = ["images/open_flower.jpg", "images/open_coffee.png", "images/open_cat.png"]


def line(t=""):
    print("=" * 72 + ("\n" + t if t else ""))


def run():
    os.makedirs("results", exist_ok=True)
    cover = "results/cover.png"
    Image.open(SRC).convert("RGB").save(cover)      # PNG без втрат як контейнер
    secret = f"{NAME}, {BIRTH}"

    line("ЕТАП 1-2. ПРИХОВУВАННЯ ПОВІДОМЛЕННЯ")
    print("Повідомлення:", secret)
    img = Image.open(cover)
    print(f"Контейнер: {cover}, {img.size[0]}x{img.size[1]}, "
          f"місткість {capacity(img)} Б (1 біт/канал)")
    info = hide_message(cover, "results/stego.png", secret, verbose=True)
    print("Результат:", info)
    print("Витягнуто:", extract_message("results/stego.png"))

    line("ЕТАП 2 (дод.). ШИФРУВАННЯ ПЕРЕД ПРИХОВУВАННЯМ")
    hide_message(cover, "results/stego_enc.png", secret, password=PASSWORD)
    print("З правильним паролем:", extract_message("results/stego_enc.png", PASSWORD))
    print("З неправильним паролем:", extract_message("results/stego_enc.png", "qwerty")[:40])
    try:
        extract_message("results/stego_enc.png")
    except ValueError as e:
        print("Без пароля:", e)
    try:
        extract_message(cover)
    except ValueError as e:
        print("З оригіналу:", e)

    line("ЕТАП 4. АНАЛІЗ ЗМІН")
    a = analyze(cover, "results/stego.png", "results/diff_map.png")
    for k, v in a.items():
        print(f"  {k:16}: {v:.2f}" if isinstance(v, float) else f"  {k:16}: {v}")

    # велике повідомлення (≈50 % місткості) для наочності
    big = (secret + " | ") * (capacity(img) // 2 // len((secret + " | ").encode()))
    hide_message(cover, "results/stego_big.png", big)
    hide_message(cover, "results/stego_big_enc.png", big, password=PASSWORD)
    b = analyze(cover, "results/stego_big.png", "results/diff_map_big.png")
    print(f"Велике повідомлення: {len(big.encode())} Б -> змінено {b['changed_pixels']} "
          f"пікселів ({b['changed_percent']:.1f} %), PSNR = {b['psnr']:.2f} дБ")
    for name in ("cover", "stego", "stego_big"):
        lsb_plane(f"results/{name}.png", f"results/lsb_{name}.png")

    line("КРОК 3. ПОШУК ПРИХОВАНИХ ПОВІДОМЛЕНЬ (атака χ²)")
    print(f"{'файл':28}{'1 %':>8}{'5 %':>8}{'25 %':>8}{'100 %':>8}  маркер")
    for p in OPEN_IMAGES + [cover, "results/stego.png", "results/stego_big.png",
                             "results/stego_big_enc.png"]:
        r = detect(p)
        print(f"{os.path.basename(p):28}" + "".join(f"{r[q]:8.3f}" for q in (0.01, 0.05, 0.25, 1.0))
              + ("  так" if r["marker"] else "  ні"))

    line("КРОК 4. МЕТАДАНІ EXIF")
    for k, v in read_exif("images/my_photo_exif.jpg").items():
        print(f"  {k}: {v}")
    clean_exif("images/my_photo_exif.jpg", "results/my_photo_clean.jpg")
    print("Після очищення:", read_exif("results/my_photo_clean.jpg") or "метаданих немає")


if __name__ == "__main__":
    run()
