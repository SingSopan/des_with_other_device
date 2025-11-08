# DES Encryption/Decryption Peer-to-Peer Communication (Pure Python)

This project implements a peer-to-peer communication system with DES encryption in Python. Devices can send and receive encrypted messages to each other over the network.

## Features

- **DES Encryption/Decryption**: Uses DES algorithm implemented in pure Python (no external crypto library)
- **Peer-to-Peer**: Each device acts as both client and server
- **Network Communication**: Uses TCP sockets for reliable message delivery
- **Easy to Use**: Simple command-line interface
- **Bi-directional**: Device A can send to Device B and vice versa

## Files

- `des_peer.py` - Main module with DESPeer class (fully configurable)
- `device_a.py` - Pre-configured as Device A (port 5001)
- `device_b.py` - Pre-configured as Device B (port 5002)
- `requirements.txt` - (Empty) No external packages required
- `simple_des.py` - Pure Python DES (ECB + PKCS#5/7) used by the peers

## Installation

No external packages are required. The DES implementation is included in `simple_des.py`.

## Usage

### Option 1: Using Pre-configured Devices (Recommended for Testing)

**On Device A (or Terminal 1):**
```bash
python device_a.py
```

**On Device B (or Terminal 2):**
```bash
python device_b.py
```

Then use the menu to send messages between devices.

### Option 2: Using Configurable Peer

**On any device:**
```bash
python des_peer.py
```

You'll be prompted to configure:
- Port number (default: 5000)
- DES encryption key (must be exactly 8 characters)

## How It Works

1. **Encryption**: Messages are encrypted using DES algorithm with ECB mode (implemented in pure Python)
2. **Encoding**: Encrypted bytes are base64-encoded for safe transmission
3. **Network**: Messages are sent via TCP sockets
4. **Reception**: Receiving device decrypts and displays the message

## Testing on Same Computer

You can test the system on a single computer using two terminals:

1. Open Terminal 1 and run:
   ```bash
   python device_a.py
   ```

2. Open Terminal 2 and run:
   ```bash
   python device_b.py
   ```

3. From Device A, choose option 1 and enter:
   - Device B IP: `localhost` or `127.0.0.1`
   - Message: Your message here

4. Device B will receive and decrypt the message automatically!

5. You can send messages back from Device B to Device A the same way.

## Testing on Different Devices

1. **Find IP addresses**: Use `ipconfig` (Windows) or `ifconfig` (Linux/Mac)

2. **Start on Device A**:
   ```bash
   python device_a.py
   ```

3. **Start on Device B**:
   ```bash
   python device_b.py
   ```

4. **Send message** from Device A to Device B:
   - Enter Device B's IP address (e.g., `192.168.1.100`)
   - Type your message

5. **Both devices must use the same encryption key!**

## Important Notes

- **Same Key**: Both devices must use the exact same 8-character key
- **Firewall**: Make sure firewall allows the port (5001, 5002, etc.)
- **Network**: Devices must be on the same network or have routing configured
- **DES**: DES is deprecated for production use; this is for educational purposes

## Example Session

**Device A:**
```
[SENDING] to localhost:5002
  Original: Hello from Device A!
  Encrypted: kR5vX2mP9qL3wY8tN1zF6sA==
[RESPONSE] Message received and decrypted successfully!
```

**Device B:**
```
[RECEIVED] Encrypted message from ('127.0.0.1', 54321):
  Encrypted: kR5vX2mP9qL3wY8tN1zF6sA==
  Decrypted: Hello from Device A!
```

## Security Note

DES is an older encryption algorithm and is no longer considered secure for sensitive data. This implementation is for educational purposes. For production use, consider using AES (Advanced Encryption Standard) instead. If you require a vetted implementation, use a reputable cryptography library (e.g., PyCA Cryptography) and modern ciphers/modes.

## Troubleshooting

- **Connection refused**: Make sure the receiving device is running
- **Decryption failed**: Check that both devices use the same key
- **Port already in use**: Change the port number or close other programs
- **Can't connect between devices**: Check firewall and network settings
