# -*- coding: utf-8 -*-
"""
Лабораторна робота №2. Захист особистих повідомлень.
Програма "Порівняльний аналіз шифрів": шифр Цезаря та шифр Віженера.

Функції:
  * шифрування / розшифрування обома методами (українська та англійська абетки);
  * генерація ключів з персональних даних:
      Цезар   – зсув = сума цифр дати народження;
      Віженер – ключ = прізвище;
  * порівняльний аналіз (довжина, частка змінених символів, індекс збігу,
    збереження частотного розподілу, розмір простору ключів);
  * криптоаналіз: brute force шифру Цезаря з автоматичним вибором зсуву
    (критерій хі-квадрат) та злом Віженера (індекс збігу + частотний аналіз);
  * побудова гістограм частот (matplotlib, необов'язково).

Запуск:  python cipher_compare.py            – демонстрація на власному тексті
         python cipher_compare.py --menu     – інтерактивне меню
"""

import sys
from collections import Counter

# ---------------------------------------------------------------------------
# Персональні дані (умовні; замінити на власні)
# ---------------------------------------------------------------------------
PERSONAL_DATA = {
    "surname": "Піскунов",
    "name": "Олександр",
    "birth_date": "15.04.2004",
}

UA = "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя"          # 33 літери
EN = "abcdefghijklmnopqrstuvwxyz"                  # 26 літер

# Відносні частоти літер (%), українська – за частотними словниками,
# англійська – за стандартною таблицею
UA_FREQ = dict(zip(UA, [
    8.0, 1.7, 5.2, 1.3, 0.01, 3.5, 4.8, 0.8, 0.7, 2.3, 6.2, 5.9, 0.9, 1.3,
    3.9, 3.7, 3.2, 7.1, 9.4, 2.9, 4.7, 4.1, 5.6, 4.0, 0.1, 1.2, 1.0, 1.4,
    0.8, 0.3, 1.7, 0.8, 2.4]))
EN_FREQ = dict(zip(EN, [
    8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.8, 4.0, 2.4, 6.7,
    7.5, 1.9, 0.1, 6.0, 6.3, 9.1, 2.8, 1.0, 2.4, 0.15, 2.0, 0.07]))


def alphabet_of(ch: str):
    """Повертає абетку, до якої належить символ (або None)."""
    low = ch.lower()
    if low in UA:
        return UA
    if low in EN:
        return EN
    return None


def shift_char(ch: str, k: int) -> str:
    """Зсуває літеру на k позицій у її абетці зі збереженням регістру."""
    abc = alphabet_of(ch)
    if abc is None:
        return ch                       # пробіли, цифри, розділові знаки – без змін
    i = (abc.index(ch.lower()) + k) % len(abc)
    return abc[i].upper() if ch.isupper() else abc[i]


# ------------------------------- Цезар -------------------------------------
def caesar_encrypt(text: str, k: int) -> str:
    return "".join(shift_char(c, k) for c in text)


def caesar_decrypt(text: str, k: int) -> str:
    return caesar_encrypt(text, -k)


# ------------------------------ Віженер ------------------------------------
def vigenere(text: str, key: str, sign: int = 1) -> str:
    """Шифр Віженера. Ключ просувається лише по літерах тексту.
    Зсув літери ключа визначається в абетці самого ключа."""
    key = [c for c in key.lower() if alphabet_of(c)]
    out, j = [], 0
    for c in text:
        abc = alphabet_of(c)
        if abc is None:
            out.append(c)
            continue
        kc = key[j % len(key)]
        k = alphabet_of(kc).index(kc)
        out.append(shift_char(c, sign * k))
        j += 1
    return "".join(out)


def vigenere_encrypt(text, key):
    return vigenere(text, key, 1)


def vigenere_decrypt(text, key):
    return vigenere(text, key, -1)


# --------------------- Ключі з персональних даних ---------------------------
def caesar_key_from_date(date: str) -> int:
    """Зсув = сума цифр дати народження (15.04.2004 -> 1+5+0+4+2+0+0+4 = 16)."""
    return sum(int(d) for d in date if d.isdigit())


def vigenere_key_from_surname(surname: str) -> str:
    return surname.lower()


# ---------------------------- Метрики ---------------------------------------
def letters(text: str, abc: str) -> str:
    return "".join(c for c in text.lower() if c in abc)


def index_of_coincidence(text: str, abc: str) -> float:
    """IC = Σ n_i(n_i-1) / (N(N-1)). Для природної мови ≈ 0.055-0.066,
    для випадкового тексту ≈ 1/|abc| (0.030 для укр., 0.038 для англ.)."""
    s = letters(text, abc)
    n = len(s)
    if n < 2:
        return 0.0
    cnt = Counter(s)
    return sum(v * (v - 1) for v in cnt.values()) / (n * (n - 1))


def changed_share(plain: str, cipher: str) -> float:
    pairs = [(a, b) for a, b in zip(plain, cipher) if alphabet_of(a)]
    return 100 * sum(a != b for a, b in pairs) / len(pairs)


def chi_square(text: str, abc: str, freq: dict) -> float:
    """Відхилення частот тексту від мовного розподілу (менше = більш схоже на мову)."""
    s = letters(text, abc)
    n = len(s) or 1
    cnt = Counter(s)
    return sum((cnt.get(c, 0) - n * freq[c] / 100) ** 2 / (n * freq[c] / 100)
               for c in abc)


# ---------------------------- Криптоаналіз ----------------------------------
def caesar_brute_force(cipher: str, abc: str = UA):
    """Перебір усіх зсувів; повертає список (зсув, хі-квадрат, текст),
    відсортований за правдоподібністю."""
    freq = UA_FREQ if abc == UA else EN_FREQ
    res = []
    for k in range(1, len(abc)):
        p = caesar_decrypt(cipher, k)
        res.append((k, chi_square(p, abc, freq), p))
    return res


def guess_vigenere_key_length(cipher: str, abc: str, max_len: int = 12) -> list:
    """Для кожної довжини L ділимо текст на L стовпців і рахуємо середній IC.
    Правильна довжина дає IC, близький до мовного."""
    s = letters(cipher, abc)
    out = []
    for L in range(1, max_len + 1):
        cols = [s[i::L] for i in range(L)]
        ic = sum(index_of_coincidence(c, abc) for c in cols) / L
        out.append((L, ic))
    return out


def break_vigenere(cipher: str, key_len: int, abc: str = UA) -> str:
    """Кожен стовпець — це шифр Цезаря; зсув шукаємо за мінімумом хі-квадрат."""
    freq = UA_FREQ if abc == UA else EN_FREQ
    s = letters(cipher, abc)
    key = ""
    for i in range(key_len):
        col = s[i::key_len]
        best = min(range(len(abc)),
                   key=lambda k: chi_square(caesar_decrypt(col, k), abc, freq))
        key += abc[best]
    return key


# --------------------------- Порівняння ------------------------------------
def compare(plain: str, results: dict, abc: str = UA) -> list:
    rows = []
    for name, (cipher, keyspace, key) in results.items():
        rows.append({
            "Алгоритм": name,
            "Ключ": key,
            "Довжина": len(cipher),
            "Змінено літер, %": round(changed_share(plain, cipher)),
            "IC": round(index_of_coincidence(cipher, abc), 4),
            "Простір ключів": keyspace,
        })
    return rows


def plot_frequencies(texts: dict, abc: str, path: str):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib не встановлено – графік пропущено")
        return
    fig, axes = plt.subplots(len(texts), 1, figsize=(10, 2.3 * len(texts)), sharex=True)
    for ax, (title, t) in zip(axes, texts.items()):
        s = letters(t, abc)
        cnt = Counter(s)
        ax.bar(list(abc), [100 * cnt.get(c, 0) / len(s) for c in abc], color="#3b6ea8")
        ax.set_title(title, fontsize=10)
        ax.set_ylabel("%")
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    print("Графік частот збережено:", path)


# --------------------------- Демонстрація ----------------------------------
DEMO_TEXT = ("Захист інформації - важлива дисципліна. Кожен студент має вміти "
             "захищати власні повідомлення від сторонніх очей, адже листування "
             "в месенджерах та електронна пошта часто містять особисті дані, "
             "паролі та документи.")


def demo():
    k = caesar_key_from_date(PERSONAL_DATA["birth_date"])
    key = vigenere_key_from_surname(PERSONAL_DATA["surname"])
    print("Порівняльний аналіз шифрів (ЛР2, Захист інформації)")
    print(f"Ключ Цезаря: сума цифр {PERSONAL_DATA['birth_date']} = {k}")
    print(f"Ключ Віженера: прізвище '{key}'")
    print("=" * 70)
    print("Відкритий текст:\n", DEMO_TEXT)
    c1 = caesar_encrypt(DEMO_TEXT, k)
    c2 = vigenere_encrypt(DEMO_TEXT, key)
    print("\n[Цезар] Шифротекст:\n", c1)
    print("[Цезар] Розшифровано:", caesar_decrypt(c1, k) == DEMO_TEXT)
    print("\n[Віженер] Шифротекст:\n", c2)
    print("[Віженер] Розшифровано:", vigenere_decrypt(c2, key) == DEMO_TEXT)

    print("\n" + "=" * 70 + "\nПОРІВНЯННЯ")
    rows = compare(DEMO_TEXT, {
        "Цезар": (c1, f"{len(UA) - 1}", str(k)),
        "Віженер": (c2, f"33^{len(key)} ≈ {33 ** len(key):.1e}", key),
    })
    print(f"{'Алгоритм':<9}{'Ключ':<10}{'Довжина':>8}{'Змінено,%':>11}{'IC':>9}  Простір ключів")
    print(f"{'Відкр.':<9}{'-':<10}{len(DEMO_TEXT):>8}{0:>11}"
          f"{index_of_coincidence(DEMO_TEXT, UA):>9.4f}  -")
    for r in rows:
        print(f"{r['Алгоритм']:<9}{r['Ключ']:<10}{r['Довжина']:>8}{r['Змінено літер, %']:>11}"
              f"{r['IC']:>9.4f}  {r['Простір ключів']}")

    print("\n" + "=" * 70 + "\nКРИПТОАНАЛІЗ 1: brute force шифру Цезаря")
    bf = caesar_brute_force(c1)
    for kk, chi, p in bf:
        mark = "  <-- " if kk == min(bf, key=lambda x: x[1])[0] else ""
        print(f"зсув {kk:2}: χ²={chi:8.1f}  {p[:40]}{mark}")
    best = min(bf, key=lambda x: x[1])
    print(f"Знайдено зсув {best[0]} за {len(bf)} спроб")

    print("\n" + "=" * 70 + "\nКРИПТОАНАЛІЗ 2: злом шифру Віженера")
    for L, ic in guess_vigenere_key_length(c2, UA):
        print(f"довжина ключа {L:2}: середній IC = {ic:.4f} " + "#" * int(ic * 600))
    lens = guess_vigenere_key_length(c2, UA)
    L = max(lens, key=lambda x: x[1])[0]
    found = break_vigenere(c2, L)
    print(f"Ймовірна довжина ключа: {L}; знайдений ключ: '{found}'")
    print("Розшифровано знайденим ключем:\n", vigenere_decrypt(c2, found)[:80], "...")

    plot_frequencies({"Відкритий текст": DEMO_TEXT,
                      f"Шифр Цезаря (зсув {k})": c1,
                      f"Шифр Віженера (ключ '{key}')": c2}, UA, "frequencies.png")


def menu():
    k = caesar_key_from_date(PERSONAL_DATA["birth_date"])
    key = vigenere_key_from_surname(PERSONAL_DATA["surname"])
    actions = {
        "1": ("Цезар: зашифрувати", lambda t: caesar_encrypt(t, k)),
        "2": ("Цезар: розшифрувати", lambda t: caesar_decrypt(t, k)),
        "3": ("Віженер: зашифрувати", lambda t: vigenere_encrypt(t, key)),
        "4": ("Віженер: розшифрувати", lambda t: vigenere_decrypt(t, key)),
        "5": ("Цезар: brute force", lambda t: "\n".join(
            f"{kk:2}: {p}" for kk, _, p in sorted(caesar_brute_force(t), key=lambda x: x[1])[:5])),
    }
    while True:
        print("\n" + "\n".join(f"{n}. {d}" for n, (d, _) in actions.items()) + "\n0. Вихід")
        ch = input("Вибір: ").strip()
        if ch == "0" or ch not in actions:
            break
        print(actions[ch][1](input("Текст: ")))


if __name__ == "__main__":
    menu() if "--menu" in sys.argv else demo()
