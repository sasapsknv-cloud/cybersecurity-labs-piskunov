# -*- coding: utf-8 -*-
"""
Лабораторна робота №3. Невидимі дані у власних файлах.
Власна реалізація LSB-стеганографії (без бібліотек стеганографії).

Можливості:
  * hide_message() / extract_message() – приховування тексту в молодших бітах
    каналів R, G, B (1 або 2 біти на канал);
  * маркер початку (сигнатура "LSB1") та довжина повідомлення в заголовку;
  * необов'язкове шифрування тексту перед приховуванням (XOR з потоком SHA-256
    від пароля);
  * покроковий режим: текст -> байти -> біти -> зміна пікселів;
  * аналіз змін: розмір файлу, кількість змінених пікселів по каналах, PSNR,
    карта відмінностей, площина молодших бітів;
  * виявлення LSB-вкладень: хі-квадрат атака (Westfeld–Pfitzmann);
  * читання та очищення EXIF-метаданих.

Бібліотеки: Pillow (читання/запис пікселів), numpy, scipy (розподіл χ²).

Запуск:
  python stego.py hide  cover.png stego.png "текст" [--password P] [--bits 1]
  python stego.py extract stego.png [--password P] [--bits 1]
  python stego.py analyze cover.png stego.png
  python stego.py detect image.png
  python stego.py exif photo.jpg [--clean out.jpg]
  python stego.py demo
"""

import hashlib
import os
import sys

import numpy as np
from PIL import Image, ExifTags
from scipy.stats import chi2

MAGIC = b"LSB1"          # маркер початку повідомлення
HEADER_LEN = len(MAGIC) + 4 + 1   # сигнатура + довжина (4 байти) + прапорець шифрування


# ----------------------------- перетворення -------------------------------
def text_to_bits(data: bytes) -> list:
    """Байти -> список бітів (старший біт першим)."""
    return [(byte >> (7 - i)) & 1 for byte in data for i in range(8)]


def bits_to_bytes(bits: list) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - len(bits) % 8, 8):
        b = 0
        for bit in bits[i:i + 8]:
            b = (b << 1) | bit
        out.append(b)
    return bytes(out)


def keystream_xor(data: bytes, password: str) -> bytes:
    """Симетричне шифрування: XOR з потоком SHA-256(пароль || лічильник)."""
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream += hashlib.sha256(password.encode() + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(data, stream))


def capacity(img: Image.Image, bits: int = 1) -> int:
    """Скільки байтів повідомлення вміщує зображення."""
    w, h = img.size
    return w * h * 3 * bits // 8 - HEADER_LEN


# ------------------------------ приховування -------------------------------
def hide_message(cover_path: str, out_path: str, message: str,
                 password: str = None, bits: int = 1, verbose: bool = False) -> dict:
    img = Image.open(cover_path).convert("RGB")
    pixels = np.array(img, dtype=np.uint8)
    flat = pixels.reshape(-1)                  # R,G,B,R,G,B,... по рядках

    payload = message.encode("utf-8")
    encrypted = password is not None
    if encrypted:
        payload = keystream_xor(payload, password)
    data = MAGIC + len(payload).to_bytes(4, "big") + bytes([encrypted]) + payload
    if len(data) * 8 > flat.size * bits:
        raise ValueError(f"Повідомлення завелике: {len(payload)} Б, "
                         f"місткість {capacity(img, bits)} Б")

    msg_bits = text_to_bits(data)
    # групуємо біти по `bits` штук – стільки молодших бітів замінюємо в кожному байті
    groups = [msg_bits[i:i + bits] for i in range(0, len(msg_bits), bits)]
    mask = 0xFF ^ ((1 << bits) - 1)            # 11111110 для bits=1
    before = flat[:len(groups)].copy()
    for i, g in enumerate(groups):
        value = int("".join(map(str, g)).ljust(bits, "0"), 2)
        flat[i] = (flat[i] & mask) | value     # очищаємо молодші біти і записуємо свої

    if verbose:
        print("Крок 1. Текст -> байти UTF-8:", message.encode("utf-8")[:12].hex(" "), "...")
        print("Крок 2. Байти -> біти (заголовок 'LSB1'):",
              " ".join("".join(map(str, msg_bits[i:i + 8])) for i in range(0, 32, 8)))
        print("Крок 3. Заміна молодших бітів (перші 4 пікселі, R G B):")
        for p in range(4):
            b0 = before[p * 3:p * 3 + 3]
            a0 = flat[p * 3:p * 3 + 3]
            print(f"   піксель {p}: ({', '.join(f'{v:3d}={v:08b}' for v in b0)})"
                  f" -> ({', '.join(f'{v:3d}' for v in a0)})")

    Image.fromarray(flat.reshape(pixels.shape)).save(out_path, format="PNG")
    return {"payload_bytes": len(payload), "total_bits": len(msg_bits),
            "used_pixels": -(-len(groups) // 3), "capacity": capacity(img, bits),
            "encrypted": encrypted}


def extract_message(stego_path: str, password: str = None, bits: int = 1) -> str:
    flat = np.array(Image.open(stego_path).convert("RGB"), dtype=np.uint8).reshape(-1)
    low = flat & ((1 << bits) - 1)

    def read_bytes(start_bit: int, n_bytes: int) -> bytes:
        need = n_bytes * 8
        first = start_bit // bits
        count = -(-(start_bit % bits + need) // bits)
        stream = []
        for v in low[first:first + count]:
            stream += [(int(v) >> (bits - 1 - i)) & 1 for i in range(bits)]
        off = start_bit % bits
        return bits_to_bytes(stream[off:off + need])

    header = read_bytes(0, HEADER_LEN)
    if header[:4] != MAGIC:
        raise ValueError("Маркер 'LSB1' не знайдено – прихованого повідомлення немає")
    length = int.from_bytes(header[4:8], "big")
    encrypted = bool(header[8])
    payload = read_bytes(HEADER_LEN * 8, length)
    if encrypted:
        if password is None:
            raise ValueError("Повідомлення зашифроване – потрібен пароль")
        payload = keystream_xor(payload, password)
    return payload.decode("utf-8", errors="replace")


# --------------------------------- аналіз ---------------------------------
def analyze(cover_path: str, stego_path: str, diff_png: str = None) -> dict:
    a = np.array(Image.open(cover_path).convert("RGB"), dtype=np.int16)
    b = np.array(Image.open(stego_path).convert("RGB"), dtype=np.int16)
    d = np.abs(a - b)
    changed_px = int(np.any(d > 0, axis=2).sum())
    total_px = a.shape[0] * a.shape[1]
    mse = float((d.astype(np.float64) ** 2).mean())
    psnr = float("inf") if mse == 0 else 10 * np.log10(255 ** 2 / mse)
    res = {
        "size_cover": os.path.getsize(cover_path),
        "size_stego": os.path.getsize(stego_path),
        "changed_pixels": changed_px,
        "changed_percent": 100 * changed_px / total_px,
        "changed_R": int((d[..., 0] > 0).sum()),
        "changed_G": int((d[..., 1] > 0).sum()),
        "changed_B": int((d[..., 2] > 0).sum()),
        "max_diff": int(d.max()),
        "psnr": psnr,
    }
    if diff_png:
        # карта відмінностей: змінені пікселі – білі, решта – чорні
        Image.fromarray((np.any(d > 0, axis=2) * 255).astype(np.uint8)).save(diff_png)
    return res


def lsb_plane(path: str, out_png: str, channel: int = 0):
    """Зберігає площину молодших бітів каналу як чорно-біле зображення."""
    a = np.array(Image.open(path).convert("RGB"), dtype=np.uint8)
    Image.fromarray(((a[..., channel] & 1) * 255).astype(np.uint8)).save(out_png)


def chi_square_attack(path: str, portion: float = 1.0) -> float:
    """Атака хі-квадрат: при LSB-вбудовуванні частоти пар значень (2k, 2k+1)
    вирівнюються. Повертає ймовірність наявності вкладення (0..1)
    для перших `portion` частки байтів зображення."""
    flat = np.array(Image.open(path).convert("RGB"), dtype=np.uint8).reshape(-1)
    flat = flat[:max(64, int(len(flat) * portion))]
    hist = np.bincount(flat, minlength=256).astype(float)
    even, odd = hist[0::2], hist[1::2]
    expected = (even + odd) / 2
    mask = expected > 4                         # пари з достатньою статистикою
    stat = (((even[mask] - expected[mask]) ** 2) / expected[mask]).sum()
    dof = mask.sum() - 1
    return float(1 - chi2.cdf(stat, dof))


def detect(path: str) -> dict:
    """Ймовірність вкладення для перших 1, 5, 25, 100 % байтів зображення."""
    res = {p: chi_square_attack(path, p) for p in (0.01, 0.05, 0.25, 1.0)}
    try:
        extract_message(path)
        res["marker"] = True
    except ValueError as e:
        res["marker"] = "пароль" in str(e)      # маркер є, але вміст зашифровано
    return res


# --------------------------------- EXIF -----------------------------------
def read_exif(path: str) -> dict:
    exif = Image.open(path).getexif()
    out = {ExifTags.TAGS.get(k, k): v for k, v in exif.items()}
    gps = exif.get_ifd(0x8825)
    if gps:
        out["GPSInfo"] = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps.items()}
    return out


def clean_exif(path: str, out_path: str):
    """Копіює лише пікселі, без метаданих."""
    img = Image.open(path)
    clean = Image.new(img.mode, img.size)
    clean.putdata(list(img.getdata()))
    clean.save(out_path, quality=95)


# --------------------------------- CLI ------------------------------------
def opt(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd = sys.argv[1]
    bits = int(opt("--bits", 1))
    pwd = opt("--password")
    if cmd == "hide":
        info = hide_message(sys.argv[2], sys.argv[3], sys.argv[4], pwd, bits, verbose=True)
        print("Приховано:", info)
    elif cmd == "extract":
        print("Витягнуте повідомлення:", extract_message(sys.argv[2], pwd, bits))
    elif cmd == "analyze":
        for k, v in analyze(sys.argv[2], sys.argv[3], "diff.png").items():
            print(f"{k:16}: {v:.2f}" if isinstance(v, float) else f"{k:16}: {v}")
    elif cmd == "detect":
        print(detect(sys.argv[2]))
    elif cmd == "exif":
        for k, v in read_exif(sys.argv[2]).items():
            print(f"{k}: {v}")
        if "--clean" in sys.argv:
            clean_exif(sys.argv[2], opt("--clean"))
            print("Метадані видалено ->", opt("--clean"))
    elif cmd == "demo":
        import demo
        demo.run()


if __name__ == "__main__":
    main()
