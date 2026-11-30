"""Secure Vehicle Data Encryption System for Connected and Autonomous Vehicles.
Flask + SQLite + AES-256-GCM (key derived from the user's secret key with PBKDF2)."""
import os, json, base64, sqlite3, secrets, re
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, g, render_template, request, session, redirect, jsonify, abort
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE, "instance", "vault.db"))
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

def load_secret():
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    p = os.path.join(os.path.dirname(DB_PATH), "secret.key")
    if not os.path.exists(p):
        open(p, "w").write(secrets.token_hex(32))
    return open(p).read().strip()

app = Flask(__name__)
app.config.update(SECRET_KEY=load_secret(), SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=bool(os.environ.get("PRODUCTION")), PERMANENT_SESSION_LIFETIME=timedelta(hours=2))

# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    c = sqlite3.connect(DB_PATH)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, label TEXT NOT NULL,
        kind TEXT NOT NULL, token TEXT NOT NULL, created TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL,
        detail TEXT, ok INTEGER NOT NULL, ip TEXT, created TEXT NOT NULL);
    """)
    c.commit(); c.close()
init_db()

def now(): return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

def log(action, detail="", ok=1, uid=None):
    db().execute("INSERT INTO logs(user_id,action,detail,ok,ip,created) VALUES(?,?,?,?,?,?)",
                 (uid if uid is not None else session.get("uid"), action, detail, ok,
                  request.headers.get("X-Forwarded-For", request.remote_addr), now()))
    db().commit()

# ---------- AES-256-GCM ----------
def derive(secret, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000).derive(secret.encode())

def encrypt(plain, secret):
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(derive(secret, salt)).encrypt(nonce, plain.encode(), None)
    return base64.urlsafe_b64encode(b"v1" + salt + nonce + ct).decode()

def decrypt(token, secret):
    raw = base64.urlsafe_b64decode(token.encode())
    if raw[:2] != b"v1" or len(raw) < 46: raise ValueError("bad token")
    salt, nonce, ct = raw[2:18], raw[18:30], raw[30:]
    return AESGCM(derive(secret, salt)).decrypt(nonce, ct, None).decode()

# ---------- auth / csrf ----------
@app.before_request
def guard():
    session.permanent = True
    session.setdefault("csrf", secrets.token_urlsafe(24))
    if request.method in ("POST", "DELETE") and request.path.startswith("/api/"):
        if request.headers.get("X-CSRF") != session["csrf"]:
            abort(400, "Invalid CSRF token")

@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Cache-Control"] = "no-store"
    return r

@app.errorhandler(400)
@app.errorhandler(404)
def err(e):
    if request.path.startswith("/api/"):
        return jsonify(error=getattr(e, "description", "Error")), e.code
    return render_template("home.html", user=None), e.code

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if "uid" not in session:
            if request.path.startswith("/api/"): return jsonify(error="Please log in."), 401
            return redirect("/login")
        return f(*a, **k)
    return w

@app.context_processor
def ctx(): return dict(user=session.get("user"), csrf=session.get("csrf"))

# ---------- pages ----------
@app.route("/")
def home(): return render_template("home.html")
@app.route("/register")
def register_page(): return render_template("register.html")
@app.route("/login")
def login_page(): return render_template("login.html")
@app.route("/logout")
def logout():
    if "uid" in session: log("Logout")
    session.clear(); return redirect("/")
@app.route("/dashboard")
@login_required
def dashboard(): return render_template("dashboard.html")
@app.route("/vehicles")
@login_required
def vehicles(): return render_template("vehicles.html")
@app.route("/encrypt")
@login_required
def encrypt_page(): return render_template("encrypt.html")
@app.route("/decrypt")
@login_required
def decrypt_page(): return render_template("decrypt.html")
@app.route("/history")
@login_required
def history(): return render_template("history.html")

# ---------- API ----------
@app.post("/api/register")
def api_register():
    d = request.get_json(force=True)
    u, e, p = d.get("username", "").strip(), d.get("email", "").strip().lower(), d.get("password", "")
    if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", u): return jsonify(error="Username: 3-30 letters, numbers or underscores."), 400
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", e): return jsonify(error="Enter a valid email address."), 400
    if len(p) < 8: return jsonify(error="Password must be at least 8 characters."), 400
    try:
        cur = db().execute("INSERT INTO users(username,email,password_hash,created) VALUES(?,?,?,?)",
                           (u, e, generate_password_hash(p), now()))
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="That username or email is already registered."), 400
    log("Register", u, uid=cur.lastrowid)
    return jsonify(ok=True)

@app.post("/api/login")
def api_login():
    d = request.get_json(force=True)
    u, p = d.get("username", "").strip(), d.get("password", "")
    since = (datetime.utcnow() - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
    fails = db().execute("SELECT COUNT(*) c FROM logs WHERE action='Login failed' AND detail=? AND created>?", (u, since)).fetchone()["c"]
    if fails >= 5:
        return jsonify(error="Too many failed attempts. Try again in 15 minutes."), 429
    row = db().execute("SELECT * FROM users WHERE username=? OR email=?", (u, u.lower())).fetchone()
    if not row or not check_password_hash(row["password_hash"], p):
        log("Login failed", u, 0, uid=row["id"] if row else None)
        return jsonify(error="Incorrect username or password."), 401
    csrf = session.get("csrf"); session.clear()
    session.update(uid=row["id"], user=row["username"], csrf=csrf or secrets.token_urlsafe(24))
    log("Login", row["username"])
    return jsonify(ok=True)

@app.post("/api/vehicles")
@login_required
def api_vehicle_add():
    d = request.get_json(force=True)
    key = d.get("key", "")
    if len(key) < 8: return jsonify(error="Encryption key must be at least 8 characters."), 400
    fields = {k: str(d.get(k, "")).strip()[:300] for k in ("vin", "make_model", "plate", "owner", "notes")}
    if not fields["vin"] or not fields["make_model"]: return jsonify(error="VIN and make/model are required."), 400
    label = (d.get("label") or fields["make_model"]).strip()[:80]
    token = encrypt(json.dumps(fields), key)
    db().execute("INSERT INTO records(user_id,label,kind,token,created) VALUES(?,?,?,?,?)",
                 (session["uid"], label, "vehicle", token, now()))
    db().commit(); log("Vehicle encrypted", label)
    return jsonify(ok=True, token=token)

@app.post("/api/encrypt")
@login_required
def api_encrypt():
    d = request.get_json(force=True)
    text, key = d.get("text", ""), d.get("key", "")
    if not text.strip(): return jsonify(error="Enter some text to encrypt."), 400
    if len(key) < 8: return jsonify(error="Encryption key must be at least 8 characters."), 400
    token = encrypt(text, key)
    if d.get("save"):
        label = (d.get("label") or "Message").strip()[:80]
        db().execute("INSERT INTO records(user_id,label,kind,token,created) VALUES(?,?,?,?,?)",
                     (session["uid"], label, "message", token, now())); db().commit()
    log("Text encrypted", "saved" if d.get("save") else "not saved")
    return jsonify(ok=True, token=token)

@app.post("/api/decrypt")
@login_required
def api_decrypt():
    d = request.get_json(force=True)
    key, token = d.get("key", ""), (d.get("token") or "").strip()
    label = "pasted token"
    if d.get("record_id"):
        r = db().execute("SELECT * FROM records WHERE id=? AND user_id=?", (d["record_id"], session["uid"])).fetchone()
        if not r: return jsonify(error="Record not found."), 404
        token, label = r["token"], r["label"]
    try:
        plain = decrypt(token, key)
    except (InvalidTag, ValueError, Exception):
        log("Decrypt failed", label, 0)
        return jsonify(error="Decryption failed. The key is wrong or the data was changed."), 400
    log("Decrypted", label)
    try: plain = json.loads(plain)
    except ValueError: pass
    return jsonify(ok=True, plain=plain)

@app.get("/api/records")
@login_required
def api_records():
    rows = db().execute("SELECT id,label,kind,token,created FROM records WHERE user_id=? ORDER BY id DESC", (session["uid"],)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.delete("/api/records/<int:rid>")
@login_required
def api_delete(rid):
    db().execute("DELETE FROM records WHERE id=? AND user_id=?", (rid, session["uid"])); db().commit()
    log("Record deleted", str(rid)); return jsonify(ok=True)

@app.get("/api/stats")
@login_required
def api_stats():
    u = session["uid"]; q = lambda s, *a: db().execute(s, a).fetchone()[0]
    recent = db().execute("SELECT action,detail,ok,created FROM logs WHERE user_id=? ORDER BY id DESC LIMIT 5", (u,)).fetchall()
    return jsonify(vehicles=q("SELECT COUNT(*) FROM records WHERE user_id=? AND kind='vehicle'", u),
                   messages=q("SELECT COUNT(*) FROM records WHERE user_id=? AND kind='message'", u),
                   decrypts=q("SELECT COUNT(*) FROM logs WHERE user_id=? AND action='Decrypted'", u),
                   failed=q("SELECT COUNT(*) FROM logs WHERE user_id=? AND ok=0", u),
                   recent=[dict(r) for r in recent])

@app.get("/api/history")
@login_required
def api_history():
    rows = db().execute("SELECT action,detail,ok,ip,created FROM logs WHERE user_id=? ORDER BY id DESC LIMIT 200", (session["uid"],)).fetchall()
    return jsonify([dict(r) for r in rows])

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=bool(os.environ.get("DEBUG")))
