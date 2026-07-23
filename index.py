from flask import Flask, request, jsonify, session, send_from_directory
import hmac
import sqlite3
import hashlib
import os
import psycopg2

app = Flask(__name__, static_folder='.', static_url_path='')
app.secret_key = os.urandom(24)  # Encrypts session cookies

DB_NAME = "bank_system.db"
DATABASE_URL = os.environ.get('DATABASE_URL')

# Dynamic parameter placeholder (%s for PostgreSQL, ? for SQLite)
PARAM = '%s' if DATABASE_URL else '?'

# ==========================================
# 1. DATABASE CONNECTION & INITIALIZATION
# ==========================================

def get_db():
    if DATABASE_URL:
        # Connect to PostgreSQL on Cloud
        return psycopg2.connect(DATABASE_URL, sslmode='require')
    else:
        # Connect to local SQLite
        conn = sqlite3.connect(DB_NAME)
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

def init_db():
    """Creates database tables dynamically based on environment (SQLite vs PostgreSQL)."""
    with get_db() as conn:
        cursor = conn.cursor()
        
        if DATABASE_URL:
            # PostgreSQL Schema
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    account_number SERIAL PRIMARY KEY,
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash BYTEA NOT NULL,
                    salt BYTEA NOT NULL,
                    balance DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS transactions (
                    id SERIAL PRIMARY KEY,
                    account_number INTEGER NOT NULL,
                    type TEXT CHECK(type IN ('DEPOSIT', 'WITHDRAWAL', 'TRANSFER_IN', 'TRANSFER_OUT')) NOT NULL,
                    amount DOUBLE PRECISION NOT NULL,
                    counterparty_account INTEGER,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (account_number) REFERENCES users (account_number)
                );
            """)
        else:
            # SQLite Schema
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    account_number INTEGER PRIMARY KEY AUTOINCREMENT,
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash BLOB NOT NULL,
                    salt BLOB NOT NULL,
                    balance REAL NOT NULL DEFAULT 0.0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_number INTEGER NOT NULL,
                    type TEXT CHECK(type IN ('DEPOSIT', 'WITHDRAWAL', 'TRANSFER_IN', 'TRANSFER_OUT')) NOT NULL,
                    amount REAL NOT NULL,
                    counterparty_account INTEGER,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (account_number) REFERENCES users (account_number)
                );
            """)
        conn.commit()

init_db()

# ==========================================
# 2. SECURITY & PASSWORD HASHING
# ==========================================

def hash_password(password: str, salt: bytes = None) -> tuple[bytes, bytes]:
    """Hashes password using PBKDF2 with SHA256 and unique salt."""
    if salt is None:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100_000)
    return pwd_hash, salt

def verify_password(stored_hash, salt, password_attempt: str) -> bool:
    """Validates login password attempt against stored DB hash safely across DB drivers."""
    stored_hash_bytes = bytes(stored_hash)
    salt_bytes = bytes(salt)
    attempt_hash, _ = hash_password(password_attempt, salt_bytes)
    return hmac.compare_digest(stored_hash_bytes, attempt_hash)

# ==========================================
# 3. ROUTE SERVING HTML PAGES
# ==========================================

@app.route('/')
def home():
    return send_from_directory('.', 'index.html')

@app.route('/<path:filename>')
def serve_static(filename):
    return send_from_directory('.', filename)

# ==========================================
# 4. API ENDPOINTS (AUTHENTICATION)
# ==========================================

@app.route('/api/signup', methods=['POST'])
def signup():
    data = request.json or {}
    first_name = data.get('first_name', '').strip()
    last_name = data.get('last_name', '').strip()
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')

    if not all([first_name, last_name, email, password]):
        return jsonify({"status": "error", "message": "All fields are required."}), 400

    pwd_hash, salt = hash_password(password)

    try:
        with get_db() as conn:
            cursor = conn.cursor()
            query = f"INSERT INTO users (first_name, last_name, email, password_hash, salt) VALUES ({PARAM}, {PARAM}, {PARAM}, {PARAM}, {PARAM})"
            cursor.execute(query, (first_name, last_name, email, pwd_hash, salt))
            
            if DATABASE_URL:
                cursor.execute("SELECT lastval();")
                account_no = cursor.fetchone()[0]
            else:
                account_no = cursor.lastrowid
                
            conn.commit()
            return jsonify({
                "status": "success", 
                "message": f"Account created! Your Account Number is #{account_no}.", 
                "account_number": account_no
            })
    except Exception as e:
        return jsonify({"status": "error", "message": "An account with this email already exists or invalid data provided."}), 400

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json or {}
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')

    with get_db() as conn:
        cursor = conn.cursor()
        query = f"SELECT account_number, first_name, last_name, password_hash, salt FROM users WHERE email = {PARAM}"
        cursor.execute(query, (email,))
        user = cursor.fetchone()

        if user and verify_password(user[3], user[4], password):
            session['user_id'] = user[0]
            session['full_name'] = f"{user[1]} {user[2]}"
            return jsonify({"status": "success", "message": "Login successful!"})

        return jsonify({"status": "error", "message": "Invalid email address or password."}), 401

@app.route('/api/forgot-password', methods=['POST'])
def forgot_password():
    data = request.json or {}
    email = data.get('email', '').strip().lower()
    new_password = data.get('new_password', '')

    with get_db() as conn:
        cursor = conn.cursor()
        query = f"SELECT account_number FROM users WHERE email = {PARAM}"
        cursor.execute(query, (email,))
        user = cursor.fetchone()

        if not user:
            return jsonify({"status": "error", "message": "No account found with this email."}), 404

        pwd_hash, salt = hash_password(new_password)
        update_query = f"UPDATE users SET password_hash = {PARAM}, salt = {PARAM} WHERE email = {PARAM}"
        cursor.execute(update_query, (pwd_hash, salt, email))
        conn.commit()
        return jsonify({"status": "success", "message": "Password updated! You can now log in."})

@app.route('/api/change-password', methods=['POST'])
def change_password():
    account_no = session.get('user_id')
    if not account_no:
        return jsonify({"status": "error", "message": "Unauthorized"}), 401

    data = request.json or {}
    old_password = data.get('old_password', '')
    new_password = data.get('new_password', '')

    with get_db() as conn:
        cursor = conn.cursor()
        query = f"SELECT password_hash, salt FROM users WHERE account_number = {PARAM}"
        cursor.execute(query, (account_no,))
        record = cursor.fetchone()

        if not record or not verify_password(record[0], record[1], old_password):
            return jsonify({"status": "error", "message": "Current password incorrect."}), 400

        new_hash, new_salt = hash_password(new_password)
        update_query = f"UPDATE users SET password_hash = {PARAM}, salt = {PARAM} WHERE account_number = {PARAM}"
        cursor.execute(update_query, (new_hash, new_salt, account_no))
        conn.commit()
        return jsonify({"status": "success", "message": "Password changed successfully!"})

@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({"status": "success", "message": "Logged out."})

# ==========================================
# 5. API ENDPOINTS (BANKING OPERATIONS)
# ==========================================

@app.route('/api/dashboard', methods=['GET'])
def get_dashboard():
    account_no = session.get('user_id')
    if not account_no:
        return jsonify({"status": "error", "message": "Unauthorized"}), 401

    with get_db() as conn:
        cursor = conn.cursor()
        bal_query = f"SELECT balance FROM users WHERE account_number = {PARAM}"
        cursor.execute(bal_query, (account_no,))
        row = cursor.fetchone()
        balance = row[0] if row else 0.0

        tx_query = f"""
            SELECT type, amount, counterparty_account, timestamp 
            FROM transactions 
            WHERE account_number = {PARAM} 
            ORDER BY timestamp DESC
        """
        cursor.execute(tx_query, (account_no,))
        tx_records = cursor.fetchall()

    history = []
    for tx in tx_records:
        counterparty = f"Acc #{tx[2]}" if tx[2] else "Self"
        history.append({
            "type": tx[0],
            "amount": tx[1],
            "counterparty": counterparty,
            "date": str(tx[3])
        })

    return jsonify({
        "status": "success",
        "account_number": account_no,
        "full_name": session.get('full_name'),
        "balance": balance,
        "history": history
    })

@app.route('/api/deposit', methods=['POST'])
def deposit():
    account_no = session.get('user_id')
    if not account_no:
        return jsonify({"status": "error", "message": "Unauthorized"}), 401

    amount = float(request.json.get('amount', 0))
    if amount <= 0:
        return jsonify({"status": "error", "message": "Enter an amount greater than $0."}), 400

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(f"UPDATE users SET balance = balance + {PARAM} WHERE account_number = {PARAM}", (amount, account_no))
        cursor.execute(f"INSERT INTO transactions (account_number, type, amount) VALUES ({PARAM}, 'DEPOSIT', {PARAM})", (account_no, amount))
        conn.commit()

    return jsonify({"status": "success", "message": f"Successfully deposited ${amount:,.2f}"})

@app.route('/api/withdraw', methods=['POST'])
def withdraw():
    account_no = session.get('user_id')
    if not account_no:
        return jsonify({"status": "error", "message": "Unauthorized"}), 401

    amount = float(request.json.get('amount', 0))
    if amount <= 0:
        return jsonify({"status": "error", "message": "Enter an amount greater than $0."}), 400

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT balance FROM users WHERE account_number = {PARAM}", (account_no,))
        current_balance = cursor.fetchone()[0]

        if amount > current_balance:
            return jsonify({"status": "error", "message": "Insufficient funds!"}), 400

        cursor.execute(f"UPDATE users SET balance = balance - {PARAM} WHERE account_number = {PARAM}", (amount, account_no))
        cursor.execute(f"INSERT INTO transactions (account_number, type, amount) VALUES ({PARAM}, 'WITHDRAWAL', {PARAM})", (account_no, amount))
        conn.commit()

    return jsonify({"status": "success", "message": f"Successfully withdrawn ${amount:,.2f}"})

@app.route('/api/transfer', methods=['POST'])
def transfer():
    account_no = session.get('user_id')
    if not account_no:
        return jsonify({"status": "error", "message": "Unauthorized"}), 401

    data = request.json or {}
    try:
        target_acc = int(data.get('target_account', 0))
        amount = float(data.get('amount', 0))
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "Invalid input values."}), 400

    if amount <= 0:
        return jsonify({"status": "error", "message": "Enter an amount greater than $0."}), 400
    if target_acc == account_no:
        return jsonify({"status": "error", "message": "You cannot transfer money to yourself."}), 400

    with get_db() as conn:
        cursor = conn.cursor()
        
        # Check sender balance
        cursor.execute(f"SELECT balance FROM users WHERE account_number = {PARAM}", (account_no,))
        sender_row = cursor.fetchone()
        if not sender_row or amount > sender_row[0]:
            return jsonify({"status": "error", "message": "Insufficient funds for transfer."}), 400

        # Check recipient exists
        cursor.execute(f"SELECT account_number FROM users WHERE account_number = {PARAM}", (target_acc,))
        if not cursor.fetchone():
            return jsonify({"status": "error", "message": f"Recipient Account #{target_acc} does not exist."}), 404

        # Atomic SQL Transaction
        try:
            # Deduct Sender
            cursor.execute(f"UPDATE users SET balance = balance - {PARAM} WHERE account_number = {PARAM}", (amount, account_no))
            cursor.execute(
                f"INSERT INTO transactions (account_number, type, amount, counterparty_account) VALUES ({PARAM}, 'TRANSFER_OUT', {PARAM}, {PARAM})",
                (account_no, amount, target_acc)
            )

            # Credit Recipient
            cursor.execute(f"UPDATE users SET balance = balance + {PARAM} WHERE account_number = {PARAM}", (amount, target_acc))
            cursor.execute(
                f"INSERT INTO transactions (account_number, type, amount, counterparty_account) VALUES ({PARAM}, 'TRANSFER_IN', {PARAM}, {PARAM})",
                (target_acc, amount, account_no)
            )

            conn.commit()
            return jsonify({"status": "success", "message": f"Transferred ${amount:,.2f} to Account #{target_acc}!"})
        except Exception as e:
            conn.rollback()
            return jsonify({"status": "error", "message": "Transfer failed. Transaction rolled back."}), 500

if __name__ == '__main__':
    print("[+] Starting StealthByte Bank Server...")
    app.run(debug=True, port=5000)