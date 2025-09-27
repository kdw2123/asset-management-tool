import subprocess, sqlite3, ipaddress, sys, os
from datetime import datetime
import telegram, asyncio

# --- CONFIGURATION ---
TELEGRAM_BOT_TOKEN = "8249601943:AAGotATvG_gV6la5wZcVneGFFzrW-n-d-pI"
TELEGRAM_CHAT_ID = "5188058898"
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
DATABASE_FILE = os.path.join(PROJECT_ROOT, 'inventory.db')
LAST_SCAN_FILE = os.path.join(PROJECT_ROOT, 'last_scan.log')

async def send_telegram_alert(device_data):
    body = f"🚨 *New Device Detected* 🚨\n- MAC: `{device_data.get('MAC', 'N/A')}`\n- IP: `{device_data.get('IP', 'N/A')}`\n- Host: `{device_data.get('Hostname', 'N/A')}`"
    try:
        bot = telegram.Bot(token=TELEGRAM_BOT_TOKEN)
        await bot.send_message(chat_id=TELEGRAM_CHAT_ID, text=body, parse_mode="Markdown")
    except Exception as e: print(f"Telegram Error: {e}")

async def update_database(device_data, scan_time):
    mac = device_data.get('MAC', 'N/A')
    if mac == 'N/A': return
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT mac_address FROM devices WHERE mac_address = ?", (mac,))
    result = cursor.fetchone()
    if result is None:
        await send_telegram_alert(device_data)
        print(f"--- New device found ({mac}). Inserting into database. ---")
        sql = """INSERT INTO devices (mac_address, ip_address, hostname, os_details, open_ports, vulnerabilities, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?);"""
        cursor.execute(sql, (mac, device_data.get('IP'), device_data.get('Hostname'), device_data.get('OS'), "\n".join(device_data.get('Ports', [])), "\n".join(device_data.get('Vulnerabilities', [])), scan_time, scan_time))
    else:
        print(f"--- Known device found ({mac}). Updating record. ---")
        # --- THIS IS THE CORRECTED SQL COMMAND BLOCK ---
        sql = """UPDATE devices 
                 SET ip_address = ?, hostname = ?, os_details = ?, open_ports = ?, vulnerabilities = ?, last_seen = ? 
                 WHERE mac_address = ?;"""
        cursor.execute(sql, (
            device_data.get('IP', 'N/A'),
            device_data.get('Hostname', 'N/A'),
            device_data.get('OS', 'N/A'),
            "\n".join(device_data.get('Ports', [])),
            "\n".join(device_data.get('Vulnerabilities', [])),
            scan_time,
            mac
        ))
        # -----------------------------------------------
    conn.commit()
    conn.close()

def get_network_to_scan():
    try:
        result = subprocess.run(["ip", "addr", "show"], capture_output=True, text=True, check=True)
        for line in result.stdout.splitlines():
            if "inet" in line and "global" in line: return str(ipaddress.ip_network(line.split()[1], strict=False))
    except Exception: return None

async def main():
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LAST_SCAN_FILE, 'w') as f: f.write(scan_time)
    network = get_network_to_scan()
    if not network: return

    nmap_command = f"sudo nmap -sV -O --script http-vuln*,smb-vuln* {network}"
    result = subprocess.run(nmap_command.split(), capture_output=True, text=True)
    
    all_hosts_data = {}
    current_host_ip = None
    for line in result.stdout.splitlines():
        if line.startswith("Nmap scan report for"):
            words = line.split()
            ip = words[-1].strip('()')
            if '.' in ip:
                current_host_ip = ip
                all_hosts_data[current_host_ip] = {'IP': ip, 'Hostname': words[4] if '(' in line else 'N/A', 'MAC': 'N/A', 'OS': 'N/A', 'Ports': [], 'Vulnerabilities': []}
        elif "MAC Address:" in line and current_host_ip: all_hosts_data[current_host_ip]['MAC'] = line.split()[2]
        elif "OS details:" in line and current_host_ip: all_hosts_data[current_host_ip]['OS'] = line.replace("OS details: ", "")
        elif "/tcp" in line and " open " in line and current_host_ip: all_hosts_data[current_host_ip]['Ports'].append(line.strip())
        elif line.strip().startswith("|") and "VULNERABLE" in line and current_host_ip: all_hosts_data[current_host_ip]['Vulnerabilities'].append(line.strip())

    if all_hosts_data:
        tasks = [update_database(data, scan_time) for data in all_hosts_data.values()]
        await asyncio.gather(*tasks)

if __name__ == "__main__":
    asyncio.run(main())