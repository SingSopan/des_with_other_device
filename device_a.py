from des_peer import DESPeer
import threading

def main():
    print("=" * 60)
    print("DEVICE A - DES Encrypted Communication")
    print("=" * 60)
    
    # Device A configuration
    PORT = 5001
    KEY = b'MySecKey'  # Must be same on both devices!
    
    peer = DESPeer(host='0.0.0.0', port=PORT, key=KEY)
    
    # Start server
    server_thread = threading.Thread(target=peer.start_server)
    server_thread.daemon = True
    server_thread.start()
    
    print(f"\n[DEVICE A] Listening on port {PORT}")
    print(f"[KEY] {KEY.decode('utf-8')}")
    print("\nReady to send/receive encrypted messages!")
    print("\nCommands:")
    print("  1 - Send message to Device B")
    print("  2 - Test encryption/decryption")
    print("  0 - Exit")
    
    try:
        while True:
            print("\n" + "-" * 60)
            choice = input("Choose option: ").strip()
            
            if choice == '1':
                # Send to Device B (assumed to be on port 5002)
                device_b_host = input("Device B IP (default localhost): ").strip()
                device_b_host = device_b_host if device_b_host else 'localhost'
                
                message = input("Enter message to send: ").strip()
                if message:
                    peer.send_message(device_b_host, 5002, message)
                    
            elif choice == '2':
                test_msg = input("Enter test message: ").strip()
                if test_msg:
                    enc = peer.encrypt_message(test_msg)
                    dec = peer.decrypt_message(enc)
                    print(f"\nOriginal:  {test_msg}")
                    print(f"Encrypted: {enc}")
                    print(f"Decrypted: {dec}")
                    print(f"Success:   {test_msg == dec}")
                    
            elif choice == '0':
                print("Exiting...")
                peer.stop_server()
                break
                
    except KeyboardInterrupt:
        print("\nExiting...")
        peer.stop_server()

if __name__ == "__main__":
    main()
