import os
import re
import sqlite3
from datetime import datetime
from urllib.parse import urlparse

from flask import Flask, render_template, request, redirect, url_for, flash
from detector import EmailScamDetector

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "history.db")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")
detector = EmailScamDetector()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                subject TEXT,
                prediction TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                reasons TEXT NOT NULL,
                email_text TEXT NOT NULL
            )
        """)

def analyze_email(subject, body):
    return detector.analyze(subject or "", body or "")

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    email_text = ""
    subject = ""
    if request.method == "POST":
        subject = request.form.get("subject", "").strip()
        email_text = request.form.get("email_text", "").strip()
        if len(email_text) < 10:
            flash("Please enter an email message with at least 10 characters.", "error")
        else:
            result = analyze_email(subject, email_text)
            with get_db() as conn:
                conn.execute(
                    """INSERT INTO analyses
                    (created_at, subject, prediction, risk_score, reasons, email_text)
                    VALUES (?, ?, ?, ?, ?, ?)""",
                    (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), subject,
                     result["label"], result["risk_score"],
                     " | ".join(result["reasons"]), email_text[:5000])
                )
    return render_template("index.html", result=result, email_text=email_text, subject=subject)

@app.route("/history")
def history():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, created_at, subject, prediction, risk_score FROM analyses ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return render_template("history.html", rows=rows)

@app.route("/history/<int:analysis_id>")
def history_detail(analysis_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if row is None:
        flash("Analysis record not found.", "error")
        return redirect(url_for("history"))
    reasons = [x for x in (row["reasons"] or "").split(" | ") if x]
    result = {
        "label": row["prediction"],
        "risk_score": row["risk_score"],
        "reasons": reasons,
        "summary": "Saved analysis from history."
    }
    return render_template("detail.html", row=row, result=result)

@app.route("/about")
def about():
    return render_template("about.html")

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
