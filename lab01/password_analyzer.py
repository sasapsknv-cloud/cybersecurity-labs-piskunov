# -*- coding: utf-8 -*-
"""

Запуск:  python password_analyzer.py            (інтерактивний режим)
         python password_analyzer.py --demo     (демонстрація на тестових паролях)
"""

import math
import re
import secrets
import string
import sys

# ---------------------------------------------------------------------------
# Персональні дані студента (умовні)
# ---------------------------------------------------------------------------
PERSONAL_DATA = {
    "surname": "Піскунов",
    "name": "Олександр",
    "patronymic": "Сергійович",
    "birth_date": "15.04.2004",
    "email": "o.piskunov@gmail.com",
    "student_id": "КВ 12345678",
}

# Таблиця транслітерації (КМУ 2010, спрощено)
TRANSLIT = {
    "а": "a", "б": "b", "в": "v", "г": "h", "ґ": "g", "д": "d", "е": "e",
    "є": "ie", "ж": "zh", "з": "z", "и": "y", "і": "i", "ї": "i", "й": "i",
    "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r",
    "с": "s", "т": "t", "у": "u", "ф": "f", "х": "kh", "ц": "ts", "ч": "ch",
    "ш": "sh", "щ": "shch", "ь": "", "ю": "iu", "я": "ia", "'": "", "’": "",
}

# Заміни символів, якими користувачі "маскують" слова (leet speak)
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                      "7": "t", "@": "a", "$": "s", "!": "i"})

# Невеликий словник найпоширеніших паролів і слів (фрагмент списків rockyou/SecLists)
COMMON_WORDS = [
    "password", "passw", "qwerty", "admin", "welcome", "login", "letmein",
    "iloveyou", "love", "monkey", "dragon", "master", "sunshine", "princess",
    "football", "secret", "shadow", "superman", "batman", "hello", "freedom",
    "ukraine", "kharkiv", "kyiv", "student", "parol", "test", "user", "root",
    "summer", "winter", "spring", "autumn", "baseball", "michael", "abc",
]

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
                 "йцукенгшщзхї", "фівапролджє", "ячсмитьбю"]


def translit(text: str) -> str:
    """Транслітерація українського тексту латиницею."""
    return "".join(TRANSLIT.get(ch, ch) for ch in text.lower())


def build_personal_tokens(data: dict) -> dict:
    """Формує набір фрагментів особистих даних, які шукатимуться в паролі."""
    tokens = {}
    for key, label in (("surname", "прізвище"), ("name", "ім'я"),
                       ("patronymic", "по батькові")):
        value = data[key].lower()
        tokens[value] = label
        tokens[translit(value)] = label + " (латиницею)"
        # перші 4 літери теж вважаємо витоком (напр. "olek", "pisk")
        tokens[translit(value)[:4]] = label + " (скорочено)"
    # поширені зменшувальні форми імені
    for short in ("sasha", "sanya", "alex", "oleks", "саша"):
        tokens[short] = "ім'я (зменшувальна форма)"

    day, month, year = data["birth_date"].split(".")
    tokens[year] = "рік народження"
    tokens[year[2:]] = "рік народження (2 цифри)"
    tokens[day + month] = "день і місяць народження"
    tokens[day + month + year] = "повна дата народження"
    tokens[day + month + year[2:]] = "дата народження (ДДММРР)"
    tokens[year + month + day] = "дата народження (РРРРММДД)"

    login = data["email"].split("@")[0].lower()
    tokens[login] = "логін e-mail"
    tokens[re.sub(r"[^a-z0-9]", "", login)] = "логін e-mail"

    digits = re.sub(r"\D", "", data["student_id"])
    tokens[digits] = "номер студентського квитка"
    tokens[digits[-4:]] = "останні 4 цифри студентського квитка"
    # прибираємо надто короткі фрагменти, щоб уникнути хибних спрацювань
    return {t: l for t, l in tokens.items() if len(t) >= 2}


def find_personal_data(password: str, tokens: dict) -> list:
    """Повертає перелік знайдених у паролі особистих даних."""
    low = password.lower()
    # варіанти: як є, з декодуванням leet, без розділювачів (15.04.04 -> 150404)
    variants = {low, low.translate(LEET), re.sub(r"[^a-zа-яєіїґ0-9]", "", low),
                re.sub(r"[^a-zа-яєіїґ0-9]", "", low.translate(LEET))}
    found = []
    for token, label in sorted(tokens.items(), key=lambda x: -len(x[0])):
        if any(token in v for v in variants):
            # не дублюємо, якщо довший фрагмент того самого типу вже знайдено
            if not any(token in f[0] for f in found):
                found.append((token, label))
    return found


def find_dictionary_words(password: str) -> list:
    low = password.lower().translate(LEET)
    return [w for w in COMMON_WORDS if len(w) >= 3 and w in low]


def find_sequences(password: str) -> list:
    """Пошук клавіатурних та алфавітних/цифрових послідовностей довжиною >= 3."""
    low = password.lower()
    seqs = set()
    sources = KEYBOARD_ROWS + ["abcdefghijklmnopqrstuvwxyz", "0123456789"]
    for src in sources:
        for i in range(len(src) - 2):
            chunk = src[i:i + 3]
            if chunk in low or chunk[::-1] in low:
                seqs.add(chunk)
    return sorted(seqs)


def find_repeats(password: str) -> list:
    return sorted({m.group(0) for m in re.finditer(r"(.)\1{2,}", password)})


def char_classes(password: str) -> dict:
    return {
        "lower": any(c.islower() for c in password),
        "upper": any(c.isupper() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any(not c.isalnum() for c in password),
        "cyrillic": any("а" <= c.lower() <= "я" or c.lower() in "єіїґ" for c in password),
    }


def entropy_bits(password: str, classes: dict) -> float:
    """Теоретична ентропія: L * log2(N), де N — розмір алфавіту."""
    pool = 0
    pool += 26 if classes["lower"] else 0
    pool += 26 if classes["upper"] else 0
    pool += 10 if classes["digit"] else 0
    pool += 33 if classes["symbol"] else 0
    pool += 33 if classes["cyrillic"] else 0
    return len(password) * math.log2(pool) if pool else 0.0


def crack_time(bits: float) -> str:
    """Орієнтовний час повного перебору при 10^10 спроб/с (офлайн-атака на GPU)."""
    seconds = 2 ** bits / 1e10 / 2
    for unit, size in (("років", 31536000), ("діб", 86400), ("год", 3600),
                       ("хв", 60)):
        if seconds >= size:
            value = seconds / size
            return (f"{value:.1e} {unit}" if value > 1e6 else f"{value:.0f} {unit}")
    return "менше 1 хв"


def analyze(password: str, data: dict = PERSONAL_DATA) -> dict:
    tokens = build_personal_tokens(data)
    classes = char_classes(password)
    personal = find_personal_data(password, tokens)
    words = find_dictionary_words(password)
    seqs = find_sequences(password)
    repeats = find_repeats(password)
    bits = entropy_bits(password, classes)

    # ---- нарахування балів (0..10) ----
    score = 0.0
    length = len(password)
    score += 1 if length >= 8 else 0
    score += 1 if length >= 12 else 0
    score += 1 if length >= 16 else 0
    score += sum(classes[k] for k in ("lower", "upper", "digit", "symbol"))  # до 4
    score += 1 if bits >= 60 else 0
    score += 2 if bits >= 80 else 0
    # ---- штрафи ----
    score -= 3 * min(len(personal), 2)
    score -= 2 if words else 0
    score -= 1 if seqs else 0
    score -= 1 if repeats else 0
    score = int(round(max(1, min(10, score))))

    levels = {1: "Дуже слабкий", 2: "Дуже слабкий", 3: "Слабкий", 4: "Слабкий",
              5: "Середній", 6: "Середній", 7: "Надійний", 8: "Надійний",
              9: "Дуже надійний", 10: "Дуже надійний"}

    # ---- рекомендації ----
    rec = []
    if personal:
        rec.append("Приберіть особисті дані (" +
                   ", ".join(sorted({l for _, l in personal})) +
                   ") — їх легко знайти в соцмережах і використати у цільовій атаці.")
    if length < 12:
        rec.append(f"Збільшіть довжину до 12–16+ символів (зараз {length}).")
    if not classes["upper"]:
        rec.append("Додайте великі літери.")
    if not classes["lower"]:
        rec.append("Додайте малі літери.")
    if not classes["digit"]:
        rec.append("Додайте цифри (не рік народження).")
    if not classes["symbol"]:
        rec.append("Додайте спеціальні символи (!, #, %, _, ...).")
    if words:
        rec.append("Не використовуйте словникові слова й популярні паролі: " + ", ".join(words) + ".")
    if seqs:
        rec.append("Уникайте послідовностей клавіш/символів: " + ", ".join(seqs) + ".")
    if repeats:
        rec.append("Уникайте повторів одного символу: " + ", ".join(repeats) + ".")
    if score >= 9 and not rec:
        rec.append("Пароль надійний. Використовуйте його лише для одного сервісу та увімкніть 2FA.")
    else:
        rec.append("Використовуйте менеджер паролів і двофакторну автентифікацію (2FA).")

    return {
        "password": password, "length": length, "classes": classes,
        "personal": personal, "words": words, "sequences": seqs,
        "repeats": repeats, "entropy": bits, "crack_time": crack_time(bits),
        "score": score, "level": levels[score], "recommendations": rec,
    }


def generate_password(length: int = 16) -> str:
    """Генерує криптографічно стійкий пароль (модуль secrets)."""
    alphabet = string.ascii_letters + string.digits + "!#%&*_-+=?"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        c = char_classes(pwd)
        if all(c[k] for k in ("lower", "upper", "digit", "symbol")):
            return pwd


def report(result: dict) -> str:
    c = result["classes"]
    yes = lambda f: "так" if f else "ні"
    lines = [
        "=" * 64,
        f"Пароль: {result['password']}",
        "-" * 64,
        f"Довжина: {result['length']}   Ентропія: {result['entropy']:.1f} біт   "
        f"Повний перебір: {result['crack_time']}" +
        ("  (цільова/словникова атака: хвилини)"
         if result["personal"] or result["words"] else ""),
        f"Малі: {yes(c['lower'])}  Великі: {yes(c['upper'])}  Цифри: {yes(c['digit'])}  "
        f"Спецсимволи: {yes(c['symbol'])}",
        "Особисті дані: " + (", ".join(f"'{t}' – {l}" for t, l in result["personal"]) or "не знайдено"),
        "Словникові слова: " + (", ".join(result["words"]) or "не знайдено"),
        "Послідовності: " + (", ".join(result["sequences"]) or "не знайдено"),
        "Повтори: " + (", ".join(result["repeats"]) or "не знайдено"),
        f"ОЦІНКА: {result['score']}/10 – {result['level']}",
        "Рекомендації:",
    ]
    lines += [f"  {i}. {r}" for i, r in enumerate(result["recommendations"], 1)]
    return "\n".join(lines)


DEMO_PASSWORDS = ["oleksandr2004", "Piskunov1504", "Sasha_15042004",
                  "P1skun0v!2004", "Oleksandr.15.04.04", "qwerty15042004", "k7#Vm2q!Zr9_Lw4x"]


def main():
    print("Аналізатор безпеки паролів (ЛР1, Захист інформації)")
    print("Користувач:", PERSONAL_DATA["surname"], PERSONAL_DATA["name"],
          PERSONAL_DATA["patronymic"], "| д.н.", PERSONAL_DATA["birth_date"])
    if "--demo" in sys.argv:
        for pwd in DEMO_PASSWORDS:
            print(report(analyze(pwd)))
        print("=" * 64)
        print("Приклад надійного пароля:", generate_password())
        return
    while True:
        pwd = input("\nВведіть пароль (Enter – вихід): ").strip()
        if not pwd:
            break
        print(report(analyze(pwd)))
    print("Приклад надійного пароля:", generate_password())


if __name__ == "__main__":
    main()
