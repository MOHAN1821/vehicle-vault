# VehicleVault – Secure Vehicle Data Encryption System for Connected and Autonomous Vehicles

Flask + SQLite + HTML/CSS/JS, with AES-256-GCM encryption (key derived from the user's key via PBKDF2-SHA256, 200,000 rounds, random salt and nonce per record).

## Run locally
```
python -m venv venv
venv\Scripts\activate          # Windows   (Mac/Linux: source venv/bin/activate)
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Open from other devices on the same Wi-Fi
The server already listens on 0.0.0.0. Find your PC's IP (`ipconfig` / `ifconfig`) and open `http://<that-ip>:5000` on a phone or tablet.

## Access from any location, any user, any device (public hosting)
**Render.com** (free): push this folder to GitHub → New Web Service → Build `pip install -r requirements.txt` → Start `gunicorn app:app`. Set env vars `SECRET_KEY` (long random text) and `PRODUCTION=1`. You get an HTTPS link that works worldwide.
**PythonAnywhere** (free, keeps SQLite file permanently): upload the folder, create a Flask web app pointing to `app.py`, set `SECRET_KEY`.
Note: Render's free tier resets the disk on redeploy; add a persistent disk (set `DB_PATH`) or use PythonAnywhere to keep data.

## Pages
Home · Register · Login · Dashboard · Vehicle details · Encrypt · Decrypt · Security history

## Security notes
- The encryption key is never stored. **If a user forgets it, the data cannot be recovered.**
- Login passwords are hashed (Werkzeug). Login locks for 15 minutes after 5 failures. CSRF token on all write requests.
- Record labels are stored unencrypted so you can find records; everything else is encrypted.
- Always use HTTPS when hosted publicly (Render/PythonAnywhere provide it).

## Structure
```
app.py            backend, API, AES logic
templates/        8 pages + base layout
static/           style.css, app.js
instance/vault.db created automatically (SQLite)
```
