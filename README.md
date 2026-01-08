# 🕵️ Automated Forensic Triage Tool (AFTT)

## Overview
A python-based forensic acquisition tool designed for first responders. It automatically captures volatile data (RAM artifacts, Network Connections) from a live system and secures it with SHA-256 hashing to maintain the chain of custody.

## Features
* ** volatile Data Collection:** Dumps running processes and active network connections.
* ** Integrity Verification:** Automatically calculates SHA-256 hashes for all evidence files.
* ** Secure Logging:** Maintains a detailed audit log of all actions performed.
* ** Portable:** Designed to run from a USB drive without installation.

## Usage
1. Install dependencies: `pip install -r requirements.txt`
2. Run the tool: `python triage.py`
3. Retrieve the `Evidence_timestamp` folder.

## Disclaimer
For educational and authorized forensic use only.
