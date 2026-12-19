# -*- coding: utf-8 -*-
"""
Лабораторна робота №6. Етичний хакінг власного застосунку.
«Студентський портал» – веб-застосунок (Flask + SQLite) у двох версіях:

  /vuln/...    – ВРАЗЛИВА: введення користувача підставляється в SQL-рядок напряму;
  /secure/...  – ЗАХИЩЕНА: параметризовані запити, перевірка введення,
                 підключення до БД лише для читання, загальні повідомлення про помилки.

Функції: авторизація, пошук студентів за прізвищем, фільтр за групою,
журнал спроб атак (/log).

Запуск:  python db_init.py && python app.py   ->  http://127.0.0.1:5000
УВАГА: вразлива версія призначена лише для локального навчального використання.
"""
import hashlib
import re
import sqlite3
from datetime import datetime

from flask import Flask, render_template, request, session, redirect

from db_init import DB

app = Flask(__name__)
app.secret_key = "lab06-demo-only"

# ---------------------------------------------------------------------------
# Журнал спроб атак (для обох версій)
# ---------------------------------------------------------------------------
SQLI_PATTERNS = [
    (r"'", "одинарна лапка"),
    (r"--|#|/\*", "коментар SQL"),
    (r"\bOR\b|\bAND\b", "логічний оператор"),
    (r"\bUNION\b", "UNION"),
    (r";", "кілька запитів"),
    (r"\b(DROP|DELETE|UPDATE|INSERT|ALTER)\b", "модифікація даних"),
    (r"sqlite_master|information_schema", "доступ до схеми БД"),
]


def detect_sqli(value: str) -> list:
    return [name for pat, name in SQLI_PATTERNS if re.search(pat, value or "", re.I)]


def log_attempt(version: str, endpoint: str, payload: str, blocked: bool):
    reasons = detect_sqli(payload)
    if not reasons:
        return
    con = sqlite3.connect(DB)
    con.execute("INSERT INTO attack_log (ts,version,endpoint,ip,payload,reason,blocked)"
                " VALUES (?,?,?,?,?,?,?)",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), version, endpoint,
                 request.remote_addr, payload, ", ".join(reasons), int(blocked)))
    con.commit()
    con.close()


def sha256(p: str) -> str:
    return hashlib.sha256(p.encode()).hexdigest()


COLUMNS = ["id", "surname", "name", "patronymic", "grp", "birth_date", "email", "phone", "avg_grade"]
PUBLIC_COLUMNS = "id, surname, name, patronymic, grp, email"


# ===========================================================================
# ВРАЗЛИВА ВЕРСІЯ
# ===========================================================================
def vuln_db():
    return sqlite3.connect(DB)


@app.route("/vuln/login", methods=["GET", "POST"])
def vuln_login():
    ctx = {"version": "vuln", "query": None, "error": None, "user": None}
    if request.method == "POST":
        u, p = request.form.get("username", ""), request.form.get("password", "")
        # НЕБЕЗПЕЧНО: конкатенація рядків
        query = ("SELECT id, username, role FROM users WHERE username = '" + u +
                 "' AND password_hash = '" + sha256(p) + "'")
        ctx["query"] = query
        log_attempt("vuln", "login", u, blocked=False)
        try:
            row = vuln_db().execute(query).fetchone()
            if row:
                session["user"] = {"id": row[0], "username": row[1], "role": row[2]}
                ctx["user"] = session["user"]
            else:
                ctx["error"] = "Невірний логін або пароль"
        except sqlite3.Error as e:
            ctx["error"] = f"Помилка бази даних: {e}"      # НЕБЕЗПЕЧНО: деталі помилки
    return render_template("login.html", **ctx)


@app.route("/vuln/search")
def vuln_search():
    q = request.args.get("q", "")
    grp = request.args.get("group", "")
    ctx = {"version": "vuln", "q": q, "group": grp, "rows": [], "query": None, "error": None}
    if q or grp:
        query = (f"SELECT {PUBLIC_COLUMNS} FROM students "
                 f"WHERE surname LIKE '%{q}%' AND grp LIKE '%{grp}%'")      # НЕБЕЗПЕЧНО
        ctx["query"] = query
        log_attempt("vuln", "search", q + " " + grp, blocked=False)
        try:
            ctx["rows"] = vuln_db().execute(query).fetchall()
        except sqlite3.Error as e:
            ctx["error"] = f"Помилка бази даних: {e}"
    return render_template("search.html", **ctx)


# ===========================================================================
# ЗАХИЩЕНА ВЕРСІЯ
# ===========================================================================
def secure_db(readonly: bool = True):
    # найменші привілеї: пошук працює з підключенням лише для читання
    return sqlite3.connect(f"file:{DB}?mode={'ro' if readonly else 'rw'}", uri=True)


GROUP_RE = re.compile(r"^[0-9.]{0,20}$")
NAME_RE = re.compile(r"^[A-Za-zА-ЩЬЮЯҐЄІЇа-щьюяґєії'’\- ]{0,40}$")


@app.route("/secure/login", methods=["GET", "POST"])
def secure_login():
    ctx = {"version": "secure", "query": None, "error": None, "user": None}
    if request.method == "POST":
        u, p = request.form.get("username", ""), request.form.get("password", "")
        query = "SELECT id, username, role FROM users WHERE username = ? AND password_hash = ?"
        ctx["query"] = query + f"    -- параметри: ({u!r}, sha256(пароль))"
        log_attempt("secure", "login", u, blocked=True)
        try:
            row = secure_db().execute(query, (u, sha256(p))).fetchone()   # параметризований запит
        except sqlite3.Error:
            row = None
        if row:
            session["user"] = {"id": row[0], "username": row[1], "role": row[2]}
            ctx["user"] = session["user"]
        else:
            ctx["error"] = "Невірний логін або пароль"
    return render_template("login.html", **ctx)


@app.route("/secure/search")
def secure_search():
    q = request.args.get("q", "")
    grp = request.args.get("group", "")
    ctx = {"version": "secure", "q": q, "group": grp, "rows": [], "query": None, "error": None}
    if q or grp:
        log_attempt("secure", "search", q + " " + grp, blocked=True)
        # перевірка введення за білим списком символів
        if not NAME_RE.match(q) or not GROUP_RE.match(grp):
            ctx["error"] = "Некоректні символи в запиті"
            return render_template("search.html", **ctx)
        query = (f"SELECT {PUBLIC_COLUMNS} FROM students "
                 "WHERE surname LIKE ? AND grp LIKE ? LIMIT 50")
        ctx["query"] = query + f"    -- параметри: ('%{q}%', '%{grp}%')"
        try:
            ctx["rows"] = secure_db().execute(query, (f"%{q}%", f"%{grp}%")).fetchall()
        except sqlite3.Error:
            ctx["error"] = "Внутрішня помилка. Спробуйте пізніше."   # без деталей
    return render_template("search.html", **ctx)


# ===========================================================================
@app.route("/log")
def attack_log():
    rows = sqlite3.connect(DB).execute(
        "SELECT ts, version, endpoint, payload, reason, blocked FROM attack_log "
        "ORDER BY id DESC LIMIT 12").fetchall()
    return render_template("log.html", rows=rows)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/")
def index():
    return render_template("index.html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
