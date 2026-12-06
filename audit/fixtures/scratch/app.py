"""Scratch app for the Phase 1 sandbox self-test.

Follows the sandbox runtime contract (app.py, requirements.txt, port 5000) and
keeps a SQLite hit counter so the self-test can prove a reset leaves no state.
"""
import os
import sqlite3

from flask import Flask, jsonify

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scratch.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY AUTOINCREMENT)")
    return conn


@app.get("/")
def index():
    return "scratch app ok\n"


@app.post("/hit")
def hit():
    with get_db() as conn:
        conn.execute("INSERT INTO hits DEFAULT VALUES")
        (count,) = conn.execute("SELECT COUNT(*) FROM hits").fetchone()
    return jsonify(hits=count)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
