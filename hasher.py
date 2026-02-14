import hashlib
import os
import sqlite3
import time
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

DB_NAME = "integrity_vault.db"

# --- PHASE 1: CRYPTO ENGINE ---
def calculate_sha256(file_path):
    """Generates SHA-256 hash with retry logic to handle file locks."""
    sha256_hash = hashlib.sha256()
    # Try up to 5 times to read the file (handles cases where OS is still writing)
    for _ in range(5):
        try:
            with open(file_path, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except (PermissionError, FileNotFoundError):
            time.sleep(0.2) # Wait for OS to release lock
    return None

# --- PHASE 2 & 4: DATABASE & BLOCKCHAIN ---
def setup_database():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS baseline 
                      (file_path TEXT PRIMARY KEY, hash_value TEXT, last_checked TEXT)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS security_ledger (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        log_data TEXT,
                        previous_hash TEXT,
                        current_hash TEXT,
                        timestamp TEXT)''')
    conn.commit()
    conn.close()

def add_to_ledger(log_entry):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT current_hash FROM security_ledger ORDER BY id DESC LIMIT 1")
    last_block = cursor.fetchone()
    prev_hash = last_block[0] if last_block else "0"*64
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    combined_data = f"{log_entry}{prev_hash}{timestamp}"
    current_hash = hashlib.sha256(combined_data.encode()).hexdigest()
    
    cursor.execute("INSERT INTO security_ledger (log_data, previous_hash, current_hash, timestamp) VALUES (?, ?, ?, ?)",
                   (log_entry, prev_hash, current_hash, timestamp))
    conn.commit()
    conn.close()

def get_stored_hash(path):
    # Normalize path for database lookup
    path = os.path.abspath(path).lower()
    conn = sqlite3.connect(DB_NAME); cursor = conn.cursor()
    cursor.execute("SELECT hash_value FROM baseline WHERE LOWER(file_path) = ?", (path,))
    res = cursor.fetchone(); conn.close()
    return res[0] if res else None

# --- PHASE 3 & 9: ROBUST MONITORING ---
class IntegrityHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if not event.is_directory:
            path = os.path.abspath(event.src_path)
            # Ignore temporary files created by editors
            if os.path.basename(path).startswith("~") or path.endswith(".tmp"):
                return
                
            current = calculate_sha256(path)
            stored = get_stored_hash(path)
            
            if stored and current:
                if current != stored:
                    msg = f"TAMPERED: {os.path.basename(path)}"
                    print(f"\n[!] ALERT: {msg}")
                    add_to_ledger(msg)
            elif current and not stored:
                print(f"\n[?] MODIFIED (Untracked): {os.path.basename(path)}")

    def on_created(self, event):
        if not event.is_directory:
            if not os.path.basename(event.src_path).startswith("~"):
                msg = f"CREATED: {os.path.basename(event.src_path)}"
                print(f"\n[+] {msg}")
                add_to_ledger(msg)

    def on_deleted(self, event):
        if not event.is_directory:
            if not os.path.basename(event.src_path).startswith("~"):
                path = os.path.abspath(event.src_path)
                # Check if it was a tracked file
                if get_stored_hash(path):
                    msg = f"DELETED (Tracked): {os.path.basename(path)}"
                    print(f"\n[-] ALERT: {msg}")
                    add_to_ledger(msg)
                else:
                    print(f"\n[-] Deleted (Untracked): {os.path.basename(path)}")

# --- UI ---
if __name__ == "__main__":
    setup_database()
    while True:
        print("\n" + "="*45)
        print("   SECURE-FILE HIDS (Blockchain Enabled)")
        print("="*45)
        print("1. Update Baseline | 2. Start Monitor | 3. Audit Ledger | 4. Exit")
        
        choice = input("\nAction >> ").strip()
        
        if choice == "1":
            folder = input("Folder Path: ").strip('"').strip()
            if os.path.exists(folder):
                for r, d, files in os.walk(folder):
                    for f in files:
                        p = os.path.abspath(os.path.join(r, f))
                        h = calculate_sha256(p)
                        conn = sqlite3.connect(DB_NAME); c = conn.cursor()
                        c.execute("INSERT OR REPLACE INTO baseline VALUES (?, ?, ?)", 
                                  (p.lower(), h, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
                        conn.commit(); conn.close()
                print("[✓] Baseline setup complete.")
        elif choice == "2":
            folder = input("Monitor Path: ").strip('"').strip()
            if os.path.exists(folder):
                obs = Observer(); obs.schedule(IntegrityHandler(), folder, recursive=True)
                obs.start()
                print(f"[*] Monitoring active on: {folder}")
                try:
                    while True: time.sleep(1)
                except KeyboardInterrupt:
                    obs.stop()
                obs.join()
        elif choice == "3":
            conn = sqlite3.connect(DB_NAME); cursor = conn.cursor()
            cursor.execute("SELECT log_data, previous_hash, current_hash, timestamp FROM security_ledger ORDER BY id ASC")
            blocks = cursor.fetchall(); conn.close()
            
            # Simple integrity check
            error = False
            expected_prev = "0"*64
            for data, prev, curr, ts in blocks:
                recalc = hashlib.sha256(f"{data}{prev}{ts}".encode()).hexdigest()
                if recalc != curr or prev != expected_prev:
                    print(f"[!] TAMPERING DETECTED IN LEDGER: {data}")
                    error = True
                expected_prev = curr
            if not error: print("[✓] Blockchain Ledger Verified.")
        elif choice == "4": break