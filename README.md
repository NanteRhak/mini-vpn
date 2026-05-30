# VPN from Scratch

A minimal, educational VPN implementation built in Python. This project demonstrates core networking and cryptographic principles by constructing a fully functional, encrypted IP-over-UDP tunnel from the ground up.

## 📁 Project Structure

```
vpn_lab/
├── vpn.py          # Entry point, CLI parsing, main event loop
├── tun.py          # TUN interface management, read/write, IP header parsing
├── tunnel.py       # Packet encapsulation & decapsulation logic
├── transport.py    # UDP socket handling (send/receive)
├── proto.py        # Protocol helpers (checksums, ICMP crafting)
└── crypto.py       # AES-256-GCM encryption & decryption
```

## 🛠️ How It Works

The application operates as a user-space virtual network host. It intercepts IP packets routed to a TUN interface, encrypts them, and forwards them over UDP to a remote peer. The remote peer decrypts, decapsulates, and injects the packets back into its own kernel network stack.

```
┌──────────────────────────────────────────────────────────┐
│                    YOUR VPN STACK                         │
│                                                           │
│  Application (ping, curl, browser)                        │
│         ↓                                                 │
│  Kernel routing → tun0                                    │
│         ↓                                                 │
│  tun.read() ─── your code ─── tun.write()                 │
│         ↓                         ↑                       │
│  tunnel.encapsulate()    tunnel.decapsulate()             │
│         ↓                         ↑                       │
│  crypto.encrypt()         crypto.decrypt()                │
│         ↓                         ↑                       │
│  transport.send()         transport.recv()                │
│         ↓                         ↑                       │
│  ┌───────────── Network ──────────────┐                   │
│  │  UDP datagrams, encrypted payload  │                   │
│  └────────────────────────────────────┘                   │
└──────────────────────────────────────────────────────────┘
```

## 🚀 Usage

*Coming soon*

## 🔑 Key Design Decisions

| Decision | Rationale |
|----------|-----------|
| TUN over TAP | Operates at Layer 3 (IP), eliminating Ethernet overhead and simplifying routing |
| UDP over TCP | Avoids head-of-line blocking, preserves packet boundaries, and is NAT-friendly |
| AES-256-GCM | Provides authenticated encryption (confidentiality + integrity) in a single, hardware-accelerated pass |
| Modular Architecture | Separates TUN I/O, network transport, tunneling logic, and cryptography for clarity and maintainability |
| `cryptography` Library | Leverages an audited, industry-standard library rather than implementing crypto primitives from scratch |
| Pre-Shared Key (PSK) | Simplifies initial configuration while establishing a secure baseline for tunnel mechanics |

## 📚 Core Concepts Covered

| Layer | Concepts |
|-------|----------|
| **Network** | `AF_PACKET` RAW sockets, `/dev/net/tun` interfaces, kernel routing, UDP transport, client/server architecture |
| **Protocols** | IPv4 header structure, ICMP, UDP, binary parsing with `struct` |
| **Packet Manipulation** | Raw byte crafting, checksum calculation, IP-in-UDP encapsulation/decapsulation |
| **Cryptography** | AES-GCM, nonce generation, authenticated encryption (AEAD) |
| **Systems & Debugging** | File descriptors, `ioctl` calls, privilege boundaries, blocking I/O, `tcpdump`/Wireshark analysis |
| **Architecture** | Progressive complexity, separation of concerns, modular Python design |

## 🔒 Security Model

- **Confidentiality:** Traffic is encrypted using AES-256-GCM, preventing eavesdropping.
- **Integrity & Authenticity:** AEAD cipher ensures packets cannot be tampered with and must originate from a key holder.
- **Wire Format:** `[nonce 12B][ciphertext][auth tag 16B]` encapsulates the original IP packet.
- **Key Management:** Uses a pre-shared 32-byte hex key. The architecture is designed to support future integration of Diffie-Hellman exchange for forward secrecy and sequence-based replay protection.