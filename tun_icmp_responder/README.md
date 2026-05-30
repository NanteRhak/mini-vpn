# Python TUN ICMP Responder


A lightweight, userspace network utility that creates a Linux TUN interface and responds to ICMP Echo Requests (`ping`) entirely in Python. Built for educational and debugging purposes, this project demonstrates low-level network programming, raw packet parsing, Internet Checksum calculation, and TUN device interaction using only the Python standard library.

## 📖 Overview

This script operates at **Layer 3 (Network Layer)** by creating a virtual TUN interface. When a host pings the configured IP address (`10.0.0.1`), the script intercepts raw IP packets, parses the IPv4 header, identifies ICMP Echo Requests, and crafts valid Echo Replies without relying on kernel-level network stacks or third-party libraries.

## ✨ Features

- **Zero External Dependencies:** Relies exclusively on Python standard libraries (`struct`, `fcntl`, `socket`, `os`, `subprocess`)
- **Layer 3 TUN Interface:** Creates a virtual network interface that routes IP packets directly to userspace
- **RFC 1071 Checksum:** Implements the standard Internet Checksum algorithm for IP and ICMP header validation
- **Real-time Packet Processing:** Reads, parses, modifies, and re-injects packets in a continuous event loop
- **Educational & Transparent:** Well-documented, low-level implementation ideal for learning network stack fundamentals

## 🛠 Requirements

- **Operating System:** Linux (requires `/dev/net/tun` and `iproute2`)
- **Python:** 3.7 or newer
- **Privileges:** `root` / `sudo` (required for TUN device access and interface configuration)
- **System Utilities:** `ip` command (standard on modern Linux distributions)

## 🚀 Quick Start

### 1. Execute the Script
```bash
# Run with elevated privileges (required for /dev/net/tun and network configuration)
sudo python3 tun_icmp_responder.py
```

### 2. Test Connectivity
Open a second terminal and ping the virtual interface:
```bash
ping 10.0.0.1
```
Successful replies will be logged in the original terminal in real-time.

### 3. Graceful Shutdown
Press `Ctrl+C` in the script's terminal to close the file descriptor and terminate the interface.

## 📐 Architecture & Packet Flow

```
[User Terminal] --> ping 10.0.0.1 --> [Kernel Network Stack] --> /dev/net/tun
                                                              |
Python Script Reads Raw IP Packet <----------------------------+
      |
      +--> parse_ip_header()     --> Extracts Src/Dst, TTL, Protocol
      |
      +--> craft_icmp_reply()    --> Swaps IPs, updates TTL, recalculates checksums
      |
      +--> os.write(tun_fd, pkt) --> Injects reply back into kernel routing
```

1. **Interface Creation:** Opens `/dev/net/tun` and uses `ioctl` (`TUNSETIFF`) to bind a Layer 3 TUN device.
2. **Configuration:** Executes `ip addr add` and `ip link set` to assign `10.0.0.1/24` and activate the interface.
3. **Packet Loop:** Reads raw IP frames (MTU up to 65535 bytes) from the TUN file descriptor.
4. **Processing:** If the packet matches IPv4 ICMP Type 8 (Echo Request), it constructs a valid Type 0 (Echo Reply), recalculates both IP and ICMP checksums, and writes it back.
5. **Logging:** Non-ICMP or malformed traffic is logged to stderr/console for debugging.

## 📖 Function Reference

| Function | Description |
|----------|-------------|
| `tun_open(name)` | Opens `/dev/net/tun`, configures it via `ioctl(TUNSETIFF)`, and returns the file descriptor. |
| `tun_config(name, ip)` | Assigns an IP address with a `/24` subnet mask and activates the interface using `ip` commands. |
| `parse_ip_header(pkt)` | Parses the first 20 bytes of an IPv4 packet. Returns a dictionary of header fields or `None` if invalid. |
| `calculate_checksum(data)` | Computes the RFC 1071 Internet Checksum for IP/ICMP header validation. Handles odd-length padding. |
| `craft_icmp_reply(request_pkt)` | Constructs an ICMP Echo Reply by swapping source/destination IPs, resetting TTL to 64, and recalculating checksums. |
| `main()` | Initializes the interface, enters the packet processing loop, handles exceptions, and manages cleanup. |

## ⚠️ Important Notes

- **Root Privileges Required:** This script must be executed with `sudo`. Creating TUN interfaces and modifying network configuration require elevated permissions.
- **IPv4 Only:** The parser expects a standard 20-byte IPv4 header without options. IPv6 and IP options are not supported.
- **Educational Scope:** Designed for learning network internals. Not hardened for production use. Lacks advanced validation, rate limiting, and sandboxing.
- **Interface Lifecycle:** TUN interfaces created via `TUNSETIFF` are tied to the process lifecycle. Closing the file descriptor automatically destroys the interface. Manual cleanup (`sudo ip link delete tun0`) is rarely required but available if needed.

## 🔧 Customization

Modify the following constants in the `main()` function to adjust behavior:
```python
INTERFACE_NAME = "tun0"   # Virtual interface name
IP_ADDRESS     = "10.0.0.1" # Assigned IP address
```
*Note: Changing the IP address will require corresponding updates to routing rules or test commands.*

## 🐛 Troubleshooting

| Issue | Solution |
|-------|----------|
| `PermissionError: [Errno 1] Operation not permitted` | Ensure you are running the script with `sudo`. |
| `FileNotFoundError: /dev/net/tun` | Load the TUN module: `sudo modprobe tun` |
| `RTNETLINK answers: Operation not permitted` | Missing root privileges or `ip` command unavailable. Run with `sudo` and ensure `iproute2` is installed. |
| `ping` shows `Destination Host Unreachable` | Verify routing: `ip route get 10.0.0.1`. Ensure the interface is UP: `ip link show tun0`. |

## 📜 License

This project is licensed under the MIT License. See the `LICENSE` file for details.

