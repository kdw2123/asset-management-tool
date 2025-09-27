import sqlite3
import os
DATABASE_FILE = os.path.join(os.path.dirname(__file__), 'inventory.db')
conn = sqlite3.connect(DATABASE_FILE)
cursor = conn.cursor()
cursor.execute("""
CREATE TABLE IF NOT EXISTS devices (
    mac_address TEXT PRIMARY KEY, ip_address TEXT, hostname TEXT,
    os_details TEXT, open_ports TEXT, vulnerabilities TEXT,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
);
""")
conn.commit()
conn.close()
print(f"--- Database '{DATABASE_FILE}' setup complete. ---")