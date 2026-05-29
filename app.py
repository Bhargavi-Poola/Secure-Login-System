from flask import Flask, render_template, request, redirect, session
from flask_bcrypt import Bcrypt
import sqlite3

app = Flask(__name__)

app.secret_key = "securekey"

bcrypt = Bcrypt(app)

# Database Create
conn = sqlite3.connect("users.db")
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    email TEXT NOT NULL,
    password TEXT NOT NULL
)
""")

conn.commit()
conn.close()

# Home Page
@app.route("/")
def home():
    return redirect("/login")

# Register Page
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]

        # Input Validation
        if len(password) < 6:
            return "Password must be at least 6 characters"

        # Password Hashing
        hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()

        # SQL Injection Safe Query
        cursor.execute(
            "INSERT INTO users(username,email,password) VALUES(?,?,?)",
            (username, email, hashed_password)
        )

        conn.commit()
        conn.close()

        return redirect("/login")

    return render_template("register.html")

# Login Page
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()

        conn.close()

        if user:

            stored_password = user[3]

            if bcrypt.check_password_hash(stored_password, password):

                session["username"] = username

                return redirect("/dashboard")

            else:
                return "Wrong Password"

        else:
            return "User Not Found"

    return render_template("login.html")

# Dashboard
@app.route("/dashboard")
def dashboard():

    if "username" in session:
        return render_template("dashboard.html", username=session["username"])

    return redirect("/login")

# Logout
@app.route("/logout")
def logout():

    session.pop("username", None)

    return redirect("/login")

if __name__ == "__main__":
    app.run(debug=True)