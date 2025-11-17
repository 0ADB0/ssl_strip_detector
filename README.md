## Overview

"Sentinel" is a defensive cybersecurity tool written in Python. Its purpose is to monitor network traffic and detect a specific, high-risk vulnerability: **Login forms being submitted over unencrypted HTTP *to domains that are known to support HTTPS*.**

This is a classic symptom of an **SSL Stripping Attack**, a common Man-in-the-Middle (MITM) technique.

This tool builds upon our previous sniffer (Task 7) by adding an active validation layer: it doesn't just *read* traffic; it *validates* the security posture of the domains being contacted.

## How it Works

This tool's logic is a combination of passive sniffing and active probing:

1.  **Passive Sniffing (Layer 7):** It uses `scapy.sniff` to listen to traffic on a specified interface, filtering for `port 80` (HTTP).
2.  **Payload Analysis:** For every HTTP packet, it checks the `Raw` payload for common login-related keywords (e.g., `username`, `password`, `login`).
3.  **Active Probing (The "Kazanma" Logic):** If a packet matches (e.g., an HTTP POST to `login.php`), the script extracts the `Host` domain (e.g., `example.com`).
4.  **SSL Validation:** The script then makes a *new, separate, secure connection* to that *same host* over `port 443` (HTTPS) using Python's `ssl` library.
5.  **Alerting:**
    * **CRITICAL (SSL STRIPPING):** If the HTTP login attempt occurs *and* our script successfully makes a valid HTTPS connection (meaning the site *does* support SSL), it raises a **"SSL STRIPPING ATTACK DETECTED"** warning. This means an attacker is likely forcing the user onto the unencrypted version of the site.
    * **WARNING (INSECURE LOGIN):** If the HTTP login attempt occurs *but* our script *fails* to connect over HTTPS (meaning the site genuinely doesn't have SSL), it raises an **"INSECURE LOGIN DETECTED"** warning.

## Use Case (Defensive / Blue Team)

This tool is designed for a "Blue Team" or network administrator in a Hackathon/CTF.

-   **While being attacked:** If you suspect a MITM attack (like our Task 6, `mitm_arp_spoofer`) is active on your network, you run this tool. It will show you *which* credentials the attacker is successfully "stripping" from HTTPS.
-   **General Auditing:** It can be run on a network to identify insecure, legacy web applications that are still sending credentials over HTTP.

## Requirements

-   Python 3.x
-   `scapy` library (`pip install scapy`)
-   **Administrator (Windows) or root (Linux/macOS) privileges** (required for `scapy.sniff`).

## How to Use

1.  Run the script with **sudo/Admin** rights, specifying the network interface to listen on.
    ```bash
    # On Linux/macOS
    sudo python3 ssl_strip_detector.py --interface en0
    
    # On Windows (in an Admin terminal)
    # (Find interface name with 'ipconfig' or 'getmac')
    python ssl_strip_detector.py --interface "Wi-Fi"
    ```
2.  The script will now monitor traffic.
3.  If any device on the network (including your own, or a victim machine if you are also running Task 6) sends a login form over HTTP, this script will analyze it and report its findings.