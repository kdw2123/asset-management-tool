from flask import Flask, render_template, redirect, url_for, jsonify, request, flash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required
import sqlite3, subprocess, sys, threading, os
import configparser

# --- Path Configuration (Corrected for your structure) ---
# The project_root is the main asset_management_tool folder
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The webapp_root is the folder this webapp.py file is in
webapp_root = os.path.dirname(os.path.abspath(__file__))

DATABASE_FILE = os.path.join(project_root, 'inventory.db')
LAST_SCAN_FILE = os.path.join(project_root, 'last_scan.log')
SCANNER_SCRIPT_PATH = os.path.join(project_root, 'scanner.py')
VENV_PYTHON = os.path.join(project_root, 'venv', 'bin', 'python3')
# --- THIS IS THE FINAL, CORRECT PATH ---
# It looks for 'config.ini' inside the 'config' folder,
# which is inside the same folder as this 'webapp.py' file.
CONFIG_FILE = os.path.join(webapp_root, 'config', 'config.ini')

app = Flask(__name__)
app.config['SECRET_KEY'] = 'a-very-secret-and-random-string-for-security'
scan_status = {"is_scanning": False}

# --- User Authentication Setup (Secure Method) ---
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

config = configparser.ConfigParser()
config.read(CONFIG_FILE)
users = {}
if 'credentials' in config:
    username = config['credentials']['username']
    password = config['credentials']['password']
    users[username] = {'password': password}

class User(UserMixin):
    def __init__(self, id):
        self.id = id

@login_manager.user_loader
def load_user(user_id):
    if user_id in users:
        return User(user_id)
    return None

# --- Scanner Background Task ---
def run_scan_in_background():
    scan_status["is_scanning"] = True
    try:
        subprocess.run([VENV_PYTHON, SCANNER_SCRIPT_PATH], check=True)
    except Exception as e:
        print(f"!!! SCANNER SCRIPT FAILED: {e} !!!")
    finally:
        scan_status["is_scanning"] = False

# --- Web Routes ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        if username in users and users[username]['password'] == password:
            user = User(username)
            login_user(user)
            return redirect(url_for('index'))
        flash('Invalid credentials. Please try again.')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    assets = []
    last_scan_time = "Never"
    view_filter = request.args.get('filter', 'online')
    try:
        if os.path.exists(LAST_SCAN_FILE):
            with open(LAST_SCAN_FILE, 'r') as f: last_scan_time = f.read().strip()
        conn = sqlite3.connect(DATABASE_FILE)
        conn.row_factory = sqlite3.Row 
        cursor = conn.cursor()
        sql_query = "SELECT * FROM devices ORDER BY last_seen DESC"
        if view_filter == 'online':
            sql_query = "SELECT * FROM devices WHERE last_seen = ? ORDER BY last_seen DESC"
            cursor.execute(sql_query, (last_scan_time,))
        else:
            cursor.execute(sql_query)
        rows = cursor.fetchall()
        for row in rows: assets.append(dict(row))
        conn.close()
    except Exception as e: print(f"Error reading data: {e}")
    return render_template('index.html', assets=assets, is_scanning=scan_status["is_scanning"], last_scan_time=last_scan_time)

@app.route('/device/<mac_address>')
@login_required
def device_details(mac_address):
    device = None
    try:
        conn = sqlite3.connect(DATABASE_FILE)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices WHERE mac_address = ?", (mac_address,))
        row = cursor.fetchone()
        if row: device = dict(row)
        conn.close()
    except Exception as e: print(f"Database error: {e}")
    return render_template('device_details.html', device=device)

@app.route('/scan-status')
@login_required
def scan_status_api():
    return jsonify({'is_scanning': scan_status["is_scanning"]})

@app.route('/scan', methods=['POST'])
@login_required
def scan_network():
    if not scan_status["is_scanning"]:
        scan_thread = threading.Thread(target=run_scan_in_background)
        scan_thread.start()
    return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/api/os_breakdown')
@login_required
def api_os_breakdown():
    os_counts = {}
    try:
        conn = sqlite3.connect(DATABASE_FILE)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT os_details, COUNT(*) as count FROM devices GROUP BY os_details")
        rows = cursor.fetchall()
        for row in rows:
            os_name = str(row['os_details']).split(',')[0].strip() if row['os_details'] else "Unknown"
            if os_name in os_counts: os_counts[os_name] += row['count']
            else: os_counts[os_name] = row['count']
        conn.close()
    except Exception: pass
    return jsonify({'labels': list(os_counts.keys()), 'data': list(os_counts.values())})

@app.route('/api/top_vulnerable')
@login_required
def api_top_vulnerable():
    vuln_hosts = []
    try:
        conn = sqlite3.connect(DATABASE_FILE)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT hostname, ip_address, LENGTH(vulnerabilities) - LENGTH(REPLACE(vulnerabilities, CHAR(10), '')) + 1 as vuln_count
            FROM devices WHERE vulnerabilities IS NOT NULL AND vulnerabilities != '' ORDER BY vuln_count DESC LIMIT 5
        """)
        rows = cursor.fetchall()
        for row in rows: vuln_hosts.append(dict(row))
        conn.close()
    except Exception: pass
    labels = [f"{host['hostname']} ({host['ip_address']})" for host in vuln_hosts]
    data = [host['vuln_count'] for host in vuln_hosts]
    return jsonify({'labels': labels, 'data': data})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)