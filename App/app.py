from flask import Flask, request, jsonify, render_template, redirect, url_for, flash, session, abort
from flask_cors import CORS
import joblib
import psycopg2
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
import os
from config import DATABASE_CONFIG
import re

project_root = os.path.dirname(os.path.abspath(__file__))
template_folder = os.path.join(project_root, 'templates')

app = Flask(__name__, template_folder=template_folder)
CORS(app)  # Apply CORS to the app
app.config.from_pyfile('config.py')

# Construct the absolute path to the Models directory
# This assumes the 'Models' directory is at the project root, one level above the 'App' directory
project_root = os.path.dirname(os.path.abspath(__file__))
model_path = os.path.join(project_root, '..', 'Models', 'sql_injection_model.pkl')
vectorizer_path = os.path.join(project_root, '..', 'Models', 'vectorizer.pkl')

# Load the model and the fitted vectorizer
try:
    model = joblib.load(model_path)
    vectorizer = joblib.load(vectorizer_path)
except FileNotFoundError:
    # If the above fails, it might be because the Models folder is inside App
    model_path = os.path.join(project_root, 'Models', 'sql_injection_model.pkl')
    vectorizer_path = os.path.join(project_root, 'Models', 'vectorizer.pkl')
    model = joblib.load(model_path)
    vectorizer = joblib.load(vectorizer_path)

conn = psycopg2.connect(**DATABASE_CONFIG)
cursor = conn.cursor()

cursor.execute('''
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL
)
''')

cursor.execute('''
CREATE TABLE IF NOT EXISTS logs (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP,
    query TEXT,
    is_sql_injection BOOLEAN,
    injection_type TEXT
)
''')
conn.commit()


def is_sql_injection(query):
    if not query or not query.strip():
        return False
    query_tfidf = vectorizer.transform([query])
    prediction = model.predict(query_tfidf)[0]
    return bool(prediction)


def classify_sql_injection(query):
    union_based_patterns = [
        r"(?i)\bUNION\b\s+\bSELECT\b",
    ]

    boolean_based_patterns = [
        r"(?i)\bAND\b\s*'[^']*'='[^']*'\s*(?:--|#)?",
        r"(?i)\bOR\b\s*'[^']*'='[^']*'\s*(?:--|#)?",
        r"(?i)\bAND\b\s*\d+\s*=\s*\d+\s*(?:--|#)?",
        r"(?i)\bOR\b\s*\d+\s*=\s*\d+\s*(?:--|#)?",
    ]

    time_based_patterns = [
        r"(?i)\bSLEEP\(\d+\)",
        r"(?i)\bpg_sleep\(\d+\)",
    ]

    out_of_band_patterns = [
        r"(?i)\b(SELECT|UPDATE|DELETE|INSERT)\b\s+\w+\s+INTO\b\s+OUTFILE\b",
        r"(?i)\b(SELECT|UPDATE|DELETE|INSERT)\b\s+\w+\s+INTO\b\s+DUMPFILE\b",
        r"(?i)\b(?:SELECT|UPDATE|DELETE|INSERT)\b\s+(?:[\w.]+|\*)\s+INTO(?:\s+OUTFILE\s+|\s+DUMPFILE\s+|[^)]*?\b(?:T\d{2,}|W\d{2,}))",
    ]

    error_based_patterns = [
        r"(?i)'.*?(?:--|#)",
        r'(?i)".*?(?:--|#)',
        r"(?i)\bAND\b\s*\d+\s*=\s*\d+\s*(?:--|#)?",
        r"(?i)\bOR\b\s*\d+\s*=\s*\d+\s*(?:--|#)?",
    ]

    if any(re.search(pattern, query) for pattern in union_based_patterns):
        return "Union-based SQLi"

    if any(re.search(pattern, query) for pattern in boolean_based_patterns):
        return "Boolean-based Blind SQLi"

    if any(re.search(pattern, query) for pattern in time_based_patterns):
        return "Time-based Blind SQLi"

    if any(re.search(pattern, query) for pattern in out_of_band_patterns):
        return "Out-of-band SQLi"

    if any(re.search(pattern, query) for pattern in error_based_patterns):
        return "Error-based SQLi"

    return "Unknown"


def log_attempt(query, is_sql_injection, injection_type):
    cursor.execute('''
                   INSERT INTO logs (timestamp, query, is_sql_injection, injection_type)
                   VALUES (%s, %s, %s, %s)
                   ''', (datetime.now(), query, is_sql_injection, injection_type))
    conn.commit()
    # Log to terminal
    print(
        f"Query: {query}, SQL Injection Detected: {is_sql_injection}, Type: {injection_type}")


def detect_and_log_request():
    for key, value in request.form.items():  # Check if the request contains potential SQL injection
        if is_sql_injection(value):
            injection_type = classify_sql_injection(value)
            log_attempt(value, True, injection_type)
            abort(400, description=f"SQL Injection Detected: {injection_type}")
    for key, value in request.args.items():
        if is_sql_injection(value):
            injection_type = classify_sql_injection(value)
            log_attempt(value, True, injection_type)
            abort(400, description=f"SQL Injection Detected: {injection_type}")


@app.before_request
def before_request():
    if request.endpoint in ['dashboard', 'logout', 'static', 'validate_query', 'index', 'login', 'register', 'test_page']:
        return

    if request.method in ['POST', 'GET']:
        detect_and_log_request()


@app.route('/register', methods=['GET', 'POST'])
def register():
    sql_injection_detected = False

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if is_sql_injection(username) or is_sql_injection(password):
            sql_injection_detected = True
        else:
            hashed_password = generate_password_hash(
                password, method='pbkdf2:sha256')
            try:
                cursor.execute('''
                               INSERT INTO users (username, password) VALUES (%s, %s)
                               ''', (username, hashed_password))
                conn.commit()
                flash('Registered successfully.', 'success')
                return redirect(url_for('login'))
            except psycopg2.IntegrityError as e:
                conn.rollback()
                if 'unique constraint' in str(e):
                    flash('User already exists.', 'danger')
                else:
                    flash(
                        'There was a problem registering, please try again later.', 'danger')

    return render_template('register.html', sql_injection_detected=sql_injection_detected)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        cursor.execute('''
                       SELECT * FROM users WHERE username = %s
                       ''', (username,))
        user = cursor.fetchone()

        if user and check_password_hash(user[2], password):
            session['username'] = username
            flash('You have logged in successfully!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Incorrect login or password!', 'danger')
            return redirect(url_for('login'))

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.pop('username', None)
    flash('You have been successfully logged out.', 'info')
    return redirect(url_for('login'))


@app.route('/')
def dashboard():
    if 'username' in session:
        logged_in = True
        cursor.execute('SELECT * FROM logs ORDER BY timestamp DESC')
        logs = cursor.fetchall()
    else:
        logged_in = False
        logs = []
    return render_template('index.html', logged_in=logged_in, logs=logs)


@app.route('/check_query', methods=['POST'])
def check_query():
    data = request.json
    query = data.get('query', '')

    is_injection = is_sql_injection(query)
    injection_type = classify_sql_injection(query)
    log_attempt(query, is_injection, injection_type)

    if is_injection:
        return jsonify({'error': f'SQL Injection attack detected: {injection_type}'}), 400

    return jsonify({'is_sql_injection': "Secure query"})


@app.route('/logs', methods=['GET'])
def get_logs():
    if 'username' in session:
        cursor.execute('SELECT * FROM logs')
        logs = cursor.fetchall()
        return jsonify(logs)
    else:
        return jsonify({'error': 'Unauthorized access'}), 401

@app.route('/test')
def test_page():
    return render_template('test.html', now=datetime.now())

@app.route('/validate', methods=['POST'])
def validate_query():
    query = request.json.get('query', '')
    result = {}

    if not query or not query.strip():
        return jsonify({
            'safe': True,
            'message': 'Query is empty.',
            'type': 'None'
        })

    # Use both the ML model and regex for detection
    is_injection_ml = is_sql_injection(query)
    injection_type_regex = classify_sql_injection(query)

    if is_injection_ml or injection_type_regex != "Unknown":
        result['safe'] = False
        result['message'] = 'SQL Injection Detected!'
        # Prioritise the more specific regex classification
        result['type'] = injection_type_regex if injection_type_regex != "Unknown" else "Detected by ML Model"
        log_attempt(query, True, result['type'])
    else:
        result['safe'] = True
        result['message'] = 'SQL Query appears Safe.'
        result['type'] = 'None'
        log_attempt(query, False, 'None')

    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True, port=5001)
