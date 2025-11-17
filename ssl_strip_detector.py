import scapy.all as scapy
from scapy.layers import http
import argparse
import socket
import ssl  # For checking HTTPS certificates
import os
import sys

# A cache to store domains we've already checked for HTTPS
# This improves performance so we don't check the same domain 100 times.
checked_domains = {}

def get_interface():
    """
    Parses command-line arguments to get the interface to sniff on.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("-i", "--interface", dest="interface", 
                        help="Interface to sniff on (e.g., 'Wi-Fi', 'en0').")
    options = parser.parse_args()
    if not options.interface:
        parser.error("[-] Please specify an interface. Use --help for more info.")
    return options.interface

def check_for_https(domain):
    """
    Checks if a given domain *actually* supports HTTPS on Port 443.
    This is the core of our detection logic.
    """
    # If already checked this domain, return the cached result
    if domain in checked_domains:
        return checked_domains[domain]

    # Create a default SSL context (for certificate verification)
    context = ssl.create_default_context()
    
    try:
        # Try to create a secure connection to the domain on port 443
        with socket.create_connection((domain, 443), timeout=2) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                # If we get here, the connection was successful and the
                # certificate is valid. The site supports HTTPS.
                print(f"[Info] {domain} supports valid HTTPS.")
                checked_domains[domain] = True
                return True
    except (socket.timeout, ssl.SSLError, socket.gaierror, ConnectionRefusedError):
        # If any error occurs (timeout, cert error, connection refused),
        # we assume it does not support HTTPS (or is down).
        print(f"[Info] {domain} does NOT support valid HTTPS.")
        checked_domains[domain] = False
        return False
    except Exception:
        checked_domains[domain] = False
        return False


def process_sniffed_packet(packet):
    """
    The main callback function for Scapy's sniff().
    It processes each packet captured.
    """
    
    # We are only interested in HTTP packets that contain data
    if not packet.haslayer(http.HTTPRequest) or not packet.haslayer(scapy.Raw):
        return

    try:
        host = packet[http.HTTPRequest].Host.decode('utf-8')
        path = packet[http.HTTPRequest].Path.decode('utf-8')
    except Exception:
        return # Ignore packets with malformed headers

    # Get the raw data payload (e.g., "username=admin&pass=123")
    try:
        payload = packet[scapy.Raw].load.decode('utf-8').lower()
    except Exception:
        payload = "" # Ignore non-decodable payloads

    # Define keywords that indicate a login attempt
    keywords = ["username", "user", "login", "password", "pass", "pwd"]
    
    # Check if this HTTP packet contains login keywords
    is_login_attempt = any(keyword in payload for keyword in keywords)
    
    if is_login_attempt:
        # This is an HTTP (unencrypted) login.
        # NOW, we check if this site *should* have been HTTPS.
        
        if check_for_https(host):
            # --- CRITICAL WARNING ---
            # The site *supports* HTTPS, but the login form
            # was submitted over *HTTP*. This is a major security risk
            # and a classic sign of an SSL Stripping attack.
            
            print(f"\n[!!!] SSL STRIPPING ATTACK DETECTED [!!!]")
            print(f"    Target URL: http://{host}{path}")
            print(f"    Reason: Login form submitted over HTTP to a domain that supports HTTPS.")
            print(f"    Payload: {packet[scapy.Raw].load.decode('utf-8')}")
            print("="*30 + "\n")
        else:
            # This is also bad, but it's not an attack, just an insecure website.
            print(f"\n[!] INSECURE LOGIN DETECTED (No SSL)")
            print(f"    Target URL: http://{host}{path}")
            print(f"    Reason: Site does not support HTTPS at all.")
            print(f"    Payload: {packet[scapy.Raw].load.decode('utf-8')}")
            print("="*60 + "\n")

def sniff(interface):
    """
    Starts the sniffing process on the specified interface.
    """
    # prn = callback function for each packet
    # store=False = do not store packets in memory
    # filter="port 80" = We only care about HTTP traffic
    print(f"[+] Starting detector on interface: {interface} (Filtering for HTTP/Port 80)")
    scapy.sniff(iface=interface, store=False, prn=process_sniffed_packet, filter="port 80")

if __name__ == "__main__":
    if os.name != 'nt' and os.geteuid() != 0:
        print("[-] This script must be run as root (sudo).")
        sys.exit(1)
    
    interface = get_interface()
    
    try:
        sniff(interface)
    except KeyboardInterrupt:
        print("\n[+] Detector stopped by user. Exiting.")
    except Exception as e:
        print(f"[-] An error occurred: {e}")
        print("[-] Ensure you are running with root/Admin privileges.")