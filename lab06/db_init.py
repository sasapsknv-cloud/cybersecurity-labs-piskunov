# -*- coding: utf-8 -*-
"""Створення навчальної бази даних з персональною інформацією (SQLite)."""
import hashlib
import os
import sqlite3

DB = os.path.join(os.path.dirname(__file__), "portal.db")


def h(p: str) -> str:
    return hashlib.sha256(p.encode()).hexdigest()


STUDENTS = [
    # прізвище, ім'я, по батькові, група, дата народження, e-mail, телефон, середній бал
    ("Піскунов", "Олександр", "Станіславович", "6.04.122.010.23.2", "15.04.2004", "o.piskunov@gmail.com", "+380 50 000 01 01", 88.4),
    ("Петров", "Тимур", "Андрійович", "6.04.122.010.23.2", "02.09.2004", "petrov.timur@gmail.com", "+380 50 000 01 02", 84.1),
    ("Коваленко", "Марія", "Олегівна", "6.04.122.010.23.2", "21.01.2005", "m.kovalenko@ukr.net", "+380 67 000 01 03", 93.7),
    ("Шевченко", "Андрій", "Іванович", "6.04.122.010.23.1", "11.11.2004", "a.shevchenko@gmail.com", "+380 63 000 01 04", 76.5),
    ("Бондаренко", "Олена", "Петрівна", "6.04.122.010.23.1", "05.06.2004", "olena.bond@gmail.com", "+380 95 000 01 05", 81.0),
    ("Ткаченко", "Дмитро", "Сергійович", "6.04.122.010.23.1", "30.03.2005", "d.tkachenko@i.ua", "+380 66 000 01 06", 69.9),
    ("Мельник", "Ірина", "Василівна", "6.04.121.010.23.1", "17.08.2004", "iryna.melnyk@gmail.com", "+380 73 000 01 07", 90.2),
]
USERS = [  # логін, пароль, роль, id студента
    ("admin", "Adm1n#Portal2026", "admin", None),
    ("piskunov", "Sasha_15042004", "student", 1),   # слабкий пароль з ЛР1
    ("petrov", "timur2004", "student", 2),
    ("kovalenko", "Kv!9mQ2#xL", "student", 3),
]


def init():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    con.executescript("""
        CREATE TABLE students (id INTEGER PRIMARY KEY, surname TEXT, name TEXT, patronymic TEXT,
            grp TEXT, birth_date TEXT, email TEXT, phone TEXT, avg_grade REAL);
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT,
            role TEXT, student_id INTEGER);
        CREATE TABLE attack_log (id INTEGER PRIMARY KEY, ts TEXT, version TEXT, endpoint TEXT,
            ip TEXT, payload TEXT, reason TEXT, blocked INTEGER);
    """)
    con.executemany("INSERT INTO students (surname,name,patronymic,grp,birth_date,email,phone,avg_grade)"
                    " VALUES (?,?,?,?,?,?,?,?)", STUDENTS)
    con.executemany("INSERT INTO users (username,password_hash,role,student_id) VALUES (?,?,?,?)",
                    [(u, h(p), r, s) for u, p, r, s in USERS])
    con.commit()
    con.close()
    print("База даних створена:", DB)


if __name__ == "__main__":
    init()
