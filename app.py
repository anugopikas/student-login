import os
import sqlite3
from datetime import datetime

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key")
DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "students.db"))


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                department TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                department TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


init_db()


@app.route("/")
def login_page():
    if session.get("logged_in"):
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/login", methods=["POST"])
def login():
    identifier = request.form.get("identifier", "").strip()
    password = request.form.get("password", "").strip()

    if not identifier or not password:
        flash("Please enter your name or email and password.", "danger")
        return redirect(url_for("login_page"))

    with get_db_connection() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE name = ? OR email = ? LIMIT 1",
            (identifier, identifier),
        ).fetchone()

    if user and check_password_hash(user["password"], password):
        session["logged_in"] = True
        session["user_name"] = user["name"]
        session["user_id"] = user["id"]
        flash("Login successful!", "success")
        return redirect(url_for("dashboard"))

    flash("Invalid username or password.", "danger")
    return redirect(url_for("login_page"))


@app.route("/register", methods=["GET", "POST"])
def register_page():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "").strip()
        department = request.form.get("department", "").strip()

        if not all([name, email, password, department]):
            flash("All fields are required.", "danger")
            return redirect(url_for("register_page"))

        if "@" not in email:
            flash("Please enter a valid email address.", "danger")
            return redirect(url_for("register_page"))

        with get_db_connection() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE name = ? OR email = ?",
                (name, email),
            ).fetchone()
            if existing:
                flash("A user with that name or email already exists.", "danger")
                return redirect(url_for("register_page"))

            conn.execute(
                "INSERT INTO users (name, email, password, department, created_at) VALUES (?, ?, ?, ?, ?)",
                (name, email, generate_password_hash(password), department, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
            conn.commit()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login_page"))

    return render_template("register.html")


@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect(url_for("login_page"))

    with get_db_connection() as conn:
        students = conn.execute(
            "SELECT * FROM students ORDER BY created_at DESC"
        ).fetchall()

    return render_template(
        "dashboard.html",
        students=students,
        user_name=session.get("user_name", "Student"),
    )


@app.route("/students", methods=["POST"])
def save_student():
    if not session.get("logged_in"):
        return redirect(url_for("login_page"))

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip()
    department = request.form.get("department", "").strip()

    if not all([name, email, department]):
        flash("All fields are required.", "danger")
        return redirect(url_for("dashboard"))

    if "@" not in email:
        flash("Please enter a valid email address.", "danger")
        return redirect(url_for("dashboard"))

    with get_db_connection() as conn:
        conn.execute(
            "INSERT INTO students (name, email, department, created_at) VALUES (?, ?, ?, ?)",
            (name, email, department, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        conn.commit()

    flash("Student saved successfully.", "success")
    return redirect(url_for("dashboard"))


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login_page"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
