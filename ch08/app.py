#!/usr/bin/env python3
"""BSCS3114 Chapter 8 - NorthStar Shop "storefront" with DELIBERATE web vulns.
Runs only on your own Host-only lab network. Endpoints:

  GET  /                         home
  POST /login     user,pass      VULNERABLE to SQL injection (string-built query)
  POST /login-safe user,pass     SAME logic but parameterised (resists SQLi) - for the fix
  GET  /search?q=                reflects q unescaped  -> reflected XSS
  GET  /invoice?id=              returns any invoice, no authorisation check -> IDOR
  GET  /ping?host=               runs `ping -c1 <host>` via shell -> command injection

Logging in as admin (e.g. by SQLi) reveals your FLAG.
"""
import os, sqlite3, subprocess
from flask import Flask, request, Response

app = Flask(__name__)
FLAG = os.environ.get("FLAG_SQLI", "FLAG{run_start_sh_first}")


def db():
    c = sqlite3.connect(":memory:")
    c.executescript("""
      CREATE TABLE users(id INTEGER, user TEXT, pass TEXT, role TEXT);
      INSERT INTO users VALUES (1,'admin','S3cr3t-Admin-9f2!','admin'),
                               (2,'alice','alice123','user'),
                               (3,'bob','bobpw','user');
      CREATE TABLE invoices(id INTEGER, owner TEXT, amount INTEGER, note TEXT);
      INSERT INTO invoices VALUES (1001,'alice',1200,'office chairs'),
                                  (1002,'bob',980,'monitor'),
                                  (1003,'admin',50000,'INTERNAL - payroll export');
    """)
    return c


PAGE = """<!doctype html><title>NorthStar Shop</title>
<h2>NorthStar Shop (lab)</h2>
<form method=post action=/login>user <input name=user> pass <input name=pass>
<button>login</button></form>
<p>ลองค้นหา: <a href="/search?q=chair">/search?q=chair</a> •
ใบแจ้งหนี้: <a href="/invoice?id=1001">/invoice?id=1001</a> •
เครื่องมือ: <a href="/ping?host=127.0.0.1">/ping?host=127.0.0.1</a></p>"""


@app.get("/")
def home():
    return PAGE


@app.post("/login")
def login():
    u, p = request.form.get("user", ""), request.form.get("pass", "")
    # VULNERABLE: user input concatenated straight into SQL
    q = "SELECT user, role FROM users WHERE user='%s' AND pass='%s'" % (u, p)
    try:
        row = db().execute(q).fetchone()
    except sqlite3.Error as e:
        return Response(f"SQL error: {e}\nquery was: {q}\n", mimetype="text/plain", status=500)
    if not row:
        return Response("login failed\n", mimetype="text/plain", status=401)
    user, role = row
    out = f"logged in as {user} (role={role})\n"
    if role == "admin":
        out += f"welcome, administrator - here is the vault:\n{FLAG}\n"
    return Response(out, mimetype="text/plain")


@app.post("/login-safe")
def login_safe():
    u, p = request.form.get("user", ""), request.form.get("pass", "")
    # FIXED: parameterised query - input can never change the SQL structure
    row = db().execute("SELECT user, role FROM users WHERE user=? AND pass=?", (u, p)).fetchone()
    if not row:
        return Response("login failed\n", mimetype="text/plain", status=401)
    user, role = row
    out = f"logged in as {user} (role={role})\n"
    if role == "admin":
        out += f"welcome, administrator - here is the vault:\n{FLAG}\n"
    return Response(out, mimetype="text/plain")


@app.get("/search")
def search():
    q = request.args.get("q", "")
    # VULNERABLE: user input echoed into HTML without encoding -> reflected XSS
    return f"<!doctype html><title>search</title><p>ผลการค้นหาสำหรับ: {q}</p>"


@app.get("/invoice")
def invoice():
    i = request.args.get("id", "")
    # VULNERABLE: returns any invoice by id with no ownership/authorisation check -> IDOR
    row = db().execute("SELECT id, owner, amount, note FROM invoices WHERE id=?", (i,)).fetchone()
    if not row:
        return Response("no such invoice\n", mimetype="text/plain", status=404)
    return Response("invoice %s | owner=%s | amount=%s | %s\n" % row, mimetype="text/plain")


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULNERABLE: user input passed to a shell -> command injection
    out = subprocess.run("ping -c1 -w1 " + host, shell=True,
                         capture_output=True, text=True)
    return Response(out.stdout + out.stderr, mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
