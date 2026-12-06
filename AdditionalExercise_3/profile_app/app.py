import os
import sqlite3

from flask import Flask, flash, redirect, render_template, request, url_for
from flask_login import (LoginManager, UserMixin, current_user, login_required,
                         login_user, logout_user)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "profiles.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}
ALLOWED_MIME = {"image/jpeg", "image/png"}

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret-key"
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  

login_manager = LoginManager(app)
login_manager.login_view = "login"

def query(sql, args=(), commit=False):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, args).fetchall()
        if commit:
            conn.commit()
        return rows
    finally:
        conn.close()

def init_db():
    query("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            image_filename TEXT
        )
    """, commit=True)
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)

class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.display_name = row["display_name"]
        self.image_filename = row["image_filename"]


@login_manager.user_loader
def load_user(user_id):
    rows = query("SELECT * FROM users WHERE id = ?", (int(user_id),))
    return User(rows[0]) if rows else None

def valid_image(file):
    """Check extension, MIME type, and the file's actual signature bytes."""
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        return False
    if file.mimetype not in ALLOWED_MIME:
        return False
    header = file.stream.read(8)
    file.stream.seek(0)
    return header.startswith(b"\x89PNG\r\n\x1a\n") or header.startswith(b"\xff\xd8\xff")

@app.route("/")
def index():
    return redirect(url_for("dashboard"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if not username or not password:
            flash("Username and password are required.", "error")
        elif query("SELECT 1 FROM users WHERE username = ?", (username,)):
            flash("Username already taken.", "error")
        else:
            query("INSERT INTO users (username, password_hash, display_name) "
                  "VALUES (?, ?, ?)",
                  (username, generate_password_hash(password), username),
                  commit=True)
            flash("Account created. Please log in.", "success")
            return redirect(url_for("login"))
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        rows = query("SELECT * FROM users WHERE username = ?",
                     (request.form["username"].strip(),))
        if rows and check_password_hash(rows[0]["password_hash"],
                                        request.form["password"]):
            login_user(User(rows[0]))
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("auth.html", mode="login")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")

@app.route("/profile", methods=["POST"])
@login_required
def update_profile():
    display_name = request.form.get("display_name", "").strip()
    file = request.files.get("image")
    new_filename = None

    if file and file.filename:
        if not valid_image(file):
            flash("Only valid .jpg, .jpeg, or .png images are allowed.", "error")
            return redirect(url_for("dashboard"))
        # Prefix with the user id so two users can't overwrite each other's file
        new_filename = f"user{current_user.id}_{secure_filename(file.filename)}"
        file.save(os.path.join(UPLOAD_FOLDER, new_filename))

    if not display_name and new_filename is None:
        flash("Enter a display name or choose an image.", "error")
        return redirect(url_for("dashboard"))

    if display_name:
        query("UPDATE users SET display_name = ? WHERE id = ?",
              (display_name, current_user.id), commit=True)
    if new_filename:
        old = current_user.image_filename
        query("UPDATE users SET image_filename = ? WHERE id = ?",
              (new_filename, current_user.id), commit=True)
        if old and old != new_filename:
            old_path = os.path.join(UPLOAD_FOLDER, old)
            if os.path.exists(old_path):
                os.remove(old_path)

    flash("Profile updated successfully!", "success")
    return redirect(url_for("dashboard"))

@app.errorhandler(413)
def too_large(_):
    flash("File too large. Maximum size is 2 MB.", "error")
    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
