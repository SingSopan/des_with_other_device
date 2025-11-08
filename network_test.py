"""
Network Diagnostics Tool for DES Peer Communication
Test connectivity before sending encrypted messages
"""

import socket
import sys

def test_ping(host):
    """Test if host is reachable via socket"""
    print(f"\n[TEST 1] Testing connection to {host}...")
    try:
        # Try to resolve hostname
        ip = socket.gethostbyname(host)
        print(f"  ✓ Host resolved: {host} -> {ip}")
        return True
    except socket.gaierror:
        print(f"  ✗ Cannot resolve hostname: {host}")
        return False

def test_port(host, port):
    """Test if specific port is open"""
    print(f"\n[TEST 2] Testing port {port} on {host}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    
    try:
        result = sock.connect_ex((host, port))
        if result == 0:
            print(f"  ✓ Port {port} is OPEN and accepting connections")
            sock.close()
            return True
        else:
            print(f"  ✗ Port {port} is CLOSED or filtered")
            print(f"     Error code: {result}")
            sock.close()
            return False
    except socket.timeout:
        print(f"  ✗ Connection timeout - host may be unreachable")
        return False
    except Exception as e:
        print(f"  ✗ Error: {e}")
        return False

def get_local_ips():
    """Get all local IP addresses"""
    print("\n[INFO] Your local IP addresses:")
    hostname = socket.gethostname()
    print(f"  Hostname: {hostname}")
    
    try:
        # Get all IP addresses
        ip_list = socket.getaddrinfo(hostname, None)
        ips = set()
        for item in ip_list:
            ip = item[4][0]
            if ':' not in ip:  # IPv4 only
                ips.add(ip)
        
        for ip in sorted(ips):
            print(f"  - {ip}")
            
    except Exception as e:
        print(f"  Error getting IPs: {e}")

def test_server_listening(port):
    """Test if we can start a server on specified port"""
    print(f"\n[TEST 3] Testing if port {port} is available locally...")
    try:
        test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        test_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        test_sock.bind(('0.0.0.0', port))
        test_sock.listen(1)
        print(f"  ✓ Port {port} is available and can be used")
        test_sock.close()
        return True
    except OSError as e:
        if e.errno == 10048:  # Port already in use
            print(f"  ⚠ Port {port} is already in use (this is OK if server is running)")
        else:
            print(f"  ✗ Cannot use port {port}: {e}")
        return False

def main():
    print("=" * 70)
    print("DES Peer - Network Diagnostics Tool")
    print("=" * 70)
    
    # Show local IPs
    get_local_ips()
    
    print("\n" + "=" * 70)
    print("DIAGNOSTIC OPTIONS:")
    print("=" * 70)
    print("1. Test connection to Device A (10.33.51.253:5001)")
    print("2. Test connection to Device B")
    print("3. Test custom IP and port")
    print("4. Test if my port is available (as server)")
    print("0. Exit")
    
    while True:
        choice = input("\nChoose option: ").strip()
        
        if choice == '1':
            # Test Device A
            host = "10.33.51.253"
            port = 5001
            test_ping(host)
            test_port(host, port)
            
            if test_port(host, port):
                print(f"\n  ✓ SUCCESS! You can send messages to {host}:{port}")
            else:
                print(f"\n  ✗ FAILED! Cannot connect to {host}:{port}")
                print("\n  Possible solutions:")
                print("    1. Make sure Device A is running (python device_a.py)")
                print("    2. Check Windows Firewall on Device A")
                print("    3. Verify VPN is connected on both devices")
                print("    4. Try: ping 10.33.51.253")
                
        elif choice == '2':
            host = input("Enter Device B IP: ").strip()
            port = int(input("Enter Device B port (default 5002): ").strip() or "5002")
            test_ping(host)
            test_port(host, port)
            
        elif choice == '3':
            host = input("Enter target IP: ").strip()
            port = int(input("Enter target port: ").strip())
            test_ping(host)
            test_port(host, port)
            
        elif choice == '4':
            port = int(input("Enter port to test (e.g., 5001 or 5002): ").strip())
            test_server_listening(port)
            
        elif choice == '0':
            print("Exiting...")
            break
        else:
            print("Invalid option!")

if __name__ == "__main__":
    main()
