# --------------------------------------------------------------------------
# AUTOMATED FORENSIC TRIAGE TOOL (AFTT)
# Version: 1.0.0
# Author: [Your Name/GitHub Username]
#
# DISCLAIMER:
# This tool is for EDUCATIONAL and AUTHORIZED FORENSIC USE only.
# The author is not responsible for misuse. Ensure you have explicit
# permission from the system owner before running this tool.
# --------------------------------------------------------------------------

import os
import sys
import datetime
import socket
import platform
import psutil
import hashlib
import logging

# --- CONFIGURATION ---
# Save evidence to a folder named "Evidence_[Timestamp]" in the current directory
TIMESTAMP = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
CASE_FOLDER = f"Evidence_{TIMESTAMP}"
LOG_FILE = f"{CASE_FOLDER}/triage_log.txt"


def setup_evidence_folder():
    """Creates the secure directory for storing evidence."""
    if not os.path.exists(CASE_FOLDER):
        os.makedirs(CASE_FOLDER)
        print(f"[*] Evidence Container Created: {CASE_FOLDER}")


def setup_logging():
    """Configures the forensic logger."""
    logging.basicConfig(
        filename=LOG_FILE,
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )
    logging.info("Triage Started. User: " + os.getlogin())


def calculate_hash(file_path):
    """Calculates SHA-256 hash of a file to ensure integrity."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def get_system_info():
    """Captures basic system information."""
    print("[*] Acquiring System Information...")
    info_file = f"{CASE_FOLDER}/system_info.txt"

    with open(info_file, "w") as f:
        f.write(f"Hostname: {socket.gethostname()}\n")
        f.write(f"OS: {platform.system()} {platform.release()}\n")
        f.write(f"Architecture: {platform.machine()}\n")
        f.write(f"Processor: {platform.processor()}\n")
        f.write(f"Time: {datetime.datetime.now()}\n")

    # Hash the file to prove it hasn't been changed
    file_hash = calculate_hash(info_file)
    logging.info(f"System Info Acquired. Hash: {file_hash}")


def get_running_processes():
    """Dumps list of running processes (Volatile Data)."""
    print("[*] Dumping Running Processes...")
    proc_file = f"{CASE_FOLDER}/processes.txt"

    with open(proc_file, "w") as f:
        f.write(f"{'PID':<10} {'NAME':<25} {'STATUS':<15}\n")
        f.write("-" * 50 + "\n")
        for proc in psutil.process_iter(['pid', 'name', 'status']):
            try:
                f.write(f"{proc.info['pid']:<10} {proc.info['name']:<25} {proc.info['status']:<15}\n")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

    logging.info(f"Process List Dumped. Hash: {calculate_hash(proc_file)}")


def get_network_connections():
    """Captures active network connections (Live Connections)."""
    print("[*] Capturing Network Connections...")
    net_file = f"{CASE_FOLDER}/network_connections.txt"

    with open(net_file, "w") as f:
        f.write(f"{'LADDR':<25} {'RADDR':<25} {'STATUS':<15}\n")
        f.write("-" * 65 + "\n")
        for conn in psutil.net_connections(kind='inet'):
            laddr = f"{conn.laddr.ip}:{conn.laddr.port}"
            raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "-"
            f.write(f"{laddr:<25} {raddr:<25} {conn.status:<15}\n")

    logging.info(f"Network Connections Captured. Hash: {calculate_hash(net_file)}")


def main():
    print("""
    #############################################
       AUTOMATED FORENSIC TRIAGE TOOL (AFTT)
    #############################################
    """)

    setup_evidence_folder()
    setup_logging()

    try:
        get_system_info()
        get_running_processes()
        get_network_connections()

        print("\n[+] Triage Complete.")
        print(f"[+] Evidence Saved to: {os.path.abspath(CASE_FOLDER)}")
        print("[+] Log File Generated.")
        logging.info("Triage Completed Successfully.")

    except Exception as e:
        print(f"\n[!] CRITICAL ERROR: {e}")
        logging.error(f"Error occurred: {e}")


if __name__ == "__main__":
    main()