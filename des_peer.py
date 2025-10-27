"""
DES Encryption/Decryption Peer Communication System
This module provides a peer-to-peer communication system with DES encryption.
Each device can act as both client and server.
"""

import socket
import threading
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
import base64
import json

class DESPeer:
    def __init__(self, host='0.0.0.0', port=5000, key=b'8bytekey'):
        """
        Initialize DES Peer
        
        Args:
            host: IP address to bind the server (default: 0.0.0.0 for all interfaces)
            port: Port number for the server
            key: 8-byte DES key (must be exactly 8 bytes)
        """
        if len(key) != 8:
            raise ValueError("DES key must be exactly 8 bytes!")
        
        self.host = host
        self.port = port
        self.key = key
        self.server_socket = None
        self.running = False
        
    def encrypt_message(self, message):
        """
        Encrypt a message using DES
        
        Args:
            message: String message to encrypt
            
        Returns:
            Base64 encoded encrypted message
        """
        try:
            cipher = DES.new(self.key, DES.MODE_ECB)
            # Convert message to bytes and pad to 8-byte blocks
            message_bytes = message.encode('utf-8')
            padded_message = pad(message_bytes, DES.block_size)
            # Encrypt and encode to base64 for safe transmission
            encrypted = cipher.encrypt(padded_message)
            return base64.b64encode(encrypted).decode('utf-8')
        except Exception as e:
            print(f"Encryption error: {e}")
            return None
    
    def decrypt_message(self, encrypted_message):
        """
        Decrypt a DES encrypted message
        
        Args:
            encrypted_message: Base64 encoded encrypted message
            
        Returns:
            Decrypted string message
        """
        try:
            cipher = DES.new(self.key, DES.MODE_ECB)
            # Decode from base64 and decrypt
            encrypted_bytes = base64.b64decode(encrypted_message)
            decrypted_padded = cipher.decrypt(encrypted_bytes)
            # Remove padding and convert to string
            decrypted = unpad(decrypted_padded, DES.block_size)
            return decrypted.decode('utf-8')
        except Exception as e:
            print(f"Decryption error: {e}")
            return None
    
    def start_server(self):
        """Start the server to listen for incoming connections"""
        self.running = True
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            print(f"[SERVER] Listening on {self.host}:{self.port}")
            
            while self.running:
                try:
                    self.server_socket.settimeout(1.0)
                    client_socket, address = self.server_socket.accept()
                    print(f"[SERVER] Connection from {address}")
                    # Handle each client in a separate thread
                    client_thread = threading.Thread(
                        target=self.handle_client, 
                        args=(client_socket, address)
                    )
                    client_thread.daemon = True
                    client_thread.start()
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        print(f"[SERVER] Error: {e}")
                        
        except Exception as e:
            print(f"[SERVER] Failed to start: {e}")
        finally:
            if self.server_socket:
                self.server_socket.close()
    
    def handle_client(self, client_socket, address):
        """Handle incoming client connection"""
        try:
            # Receive encrypted message
            encrypted_data = client_socket.recv(4096).decode('utf-8')
            
            if encrypted_data:
                print(f"\n[RECEIVED] Encrypted message from {address}:")
                print(f"  Encrypted: {encrypted_data}")
                
                # Decrypt the message
                decrypted_message = self.decrypt_message(encrypted_data)
                
                if decrypted_message:
                    print(f"  Decrypted: {decrypted_message}")
                    
                    # Send acknowledgment
                    response = f"Message received and decrypted successfully!"
                    client_socket.send(response.encode('utf-8'))
                else:
                    client_socket.send(b"Decryption failed!")
                    
        except Exception as e:
            print(f"[SERVER] Error handling client: {e}")
        finally:
            client_socket.close()
    
    def send_message(self, target_host, target_port, message):
        """
        Send an encrypted message to another peer
        
        Args:
            target_host: IP address of the target device
            target_port: Port number of the target device
            message: Plain text message to send
        """
        try:
            # Encrypt the message
            encrypted_message = self.encrypt_message(message)
            
            if not encrypted_message:
                print("[CLIENT] Encryption failed!")
                return False
            
            print(f"\n[SENDING] to {target_host}:{target_port}")
            print(f"  Original: {message}")
            print(f"  Encrypted: {encrypted_message}")
            
            # Create socket and connect
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.connect((target_host, target_port))
            
            # Send encrypted message
            client_socket.send(encrypted_message.encode('utf-8'))
            
            # Wait for response
            response = client_socket.recv(1024).decode('utf-8')
            print(f"[RESPONSE] {response}")
            
            client_socket.close()
            return True
            
        except Exception as e:
            print(f"[CLIENT] Error: {e}")
            return False
    
    def stop_server(self):
        """Stop the server"""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        print("[SERVER] Stopped")


def main():
    """Main function to run the DES Peer"""
    print("=" * 60)
    print("DES Encryption/Decryption Peer-to-Peer Communication")
    print("=" * 60)
    
    # Configuration
    print("\n--- Configuration ---")
    port = input("Enter port to listen on (default 5000): ").strip()
    port = int(port) if port else 5000
    
    key_input = input("Enter 8-character DES key (default 'MySecKey'): ").strip()
    key = key_input.encode('utf-8') if key_input and len(key_input) == 8 else b'MySecKey'
    
    if len(key) != 8:
        print("Warning: Key must be 8 bytes. Using default key 'MySecKey'")
        key = b'MySecKey'
    
    # Initialize peer
    peer = DESPeer(host='0.0.0.0', port=port, key=key)
    
    # Start server in a separate thread
    server_thread = threading.Thread(target=peer.start_server)
    server_thread.daemon = True
    server_thread.start()
    
    print(f"\n[INFO] Server started on port {port}")
    print(f"[INFO] DES Key: {key.decode('utf-8')}")
    print("\nCommands:")
    print("  send    - Send encrypted message to another device")
    print("  test    - Test encryption/decryption locally")
    print("  quit    - Exit the program")
    
    # Main loop
    try:
        while True:
            print("\n" + "-" * 60)
            command = input("Enter command: ").strip().lower()
            
            if command == 'send':
                target_host = input("Enter target IP address: ").strip()
                target_port = input("Enter target port: ").strip()
                target_port = int(target_port) if target_port else 5000
                
                message = input("Enter message to send: ").strip()
                
                if message:
                    peer.send_message(target_host, target_port, message)
                else:
                    print("Message cannot be empty!")
                    
            elif command == 'test':
                test_message = input("Enter test message: ").strip()
                if test_message:
                    encrypted = peer.encrypt_message(test_message)
                    print(f"\nOriginal: {test_message}")
                    print(f"Encrypted: {encrypted}")
                    decrypted = peer.decrypt_message(encrypted)
                    print(f"Decrypted: {decrypted}")
                    print(f"Match: {test_message == decrypted}")
                    
            elif command == 'quit':
                print("\nShutting down...")
                peer.stop_server()
                break
                
            else:
                print("Unknown command! Use 'send', 'test', or 'quit'")
                
    except KeyboardInterrupt:
        print("\n\nShutting down...")
        peer.stop_server()


if __name__ == "__main__":
    main()
