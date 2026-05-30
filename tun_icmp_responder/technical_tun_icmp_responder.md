
# TUN Device ICMP Responder

## Overview

This Python script creates a virtual network interface (TUN device) on Linux that intercepts IP packets at Layer 3. It specifically handles ICMP Echo Requests (ping) by crafting and sending back ICMP Echo Replies, effectively acting as a minimal ping responder. The script demonstrates low-level network programming, including raw packet parsing, checksum calculation, and TUN/TAP device manipulation.

**Key Features:**
- Creates and configures a TUN interface (`tun0`) with a specified IP address
- Parses IPv4 headers to extract source/destination addresses and protocol information
- Crafts valid ICMP Echo Reply packets in response to ICMP Echo Requests
- Calculates Internet Checksums per RFC 1071 for both IP and ICMP headers
- Runs in a loop, reading packets from the TUN device and responding appropriately

**Requirements:**
- Linux operating system
- Root privileges (sudo) to create TUN devices and configure network interfaces
- Python 3.x with standard library modules only

---

## Architecture

The script follows a linear execution flow:

1. **Initialization**: Open TUN device and configure network interface
2. **Packet Loop**: Continuously read packets from the TUN file descriptor
3. **Packet Processing**: Parse IP headers, identify ICMP packets, craft replies
4. **Response**: Write crafted reply packets back to the TUN device
5. **Cleanup**: Close file descriptors on exit

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│  TUN Device  │◄────│  Packet Loop  │────►│ IP Parser   │
│  (tun0)      │     │  (read/write) │     │             │
└─────────────┘     └──────────────┘     └──────┬──────┘
                                                │
                                          ┌─────▼──────┐
                                          │ ICMP Handler│
                                          │ & Crafting  │
                                          └─────────────┘
```

---

## Constants

```python
TUNSETIFF = 0x400454ca
IFF_TUN   = 0x0001
IFF_NO_PI = 0x1000
```

| Constant | Value | Description |
|----------|-------|-------------|
| `TUNSETIFF` | `0x400454ca` | ioctl command code for setting TUN/TAP interface parameters. This is a platform-specific constant defined in Linux kernel headers (`linux/if_tun.h`). |
| `IFF_TUN` | `0x0001` | Flag indicating the device should operate in TUN mode (Layer 3, IP packets only). Contrast with TAP mode (Layer 2, Ethernet frames). |
| `IFF_NO_PI` | `0x1000` | Flag disabling "Packet Information" header. When set, the kernel does not prepend a 4-byte header to packets, delivering raw IP packets directly. |

---

## Functions

### `tun_open(name="tun0")`

Opens a TUN device and returns its file descriptor.

**Parameters:**
- `name` (str): Name for the TUN interface (default: `"tun0"`). Limited to 15 characters.

**Returns:**
- `int`: File descriptor for the TUN device.

**Raises:**
- `OSError`: If the system is not Linux or if the ioctl call fails.

**Implementation Details:**

1. **Platform Check**: Verifies the operating system is Linux using `platform.system()`. TUN/TAP devices are Linux-specific; other Unix-like systems may have different mechanisms.

2. **Device Opening**: Opens `/dev/net/tun` with read-write permissions (`os.O_RDWR`). This special device file is the entry point to the TUN/TAP driver.

3. **Interface Request Structure**: Constructs a binary structure using `struct.pack()` with format `"16sH"`:
   - `16s`: 16-byte string for the interface name (null-padded). The name is truncated to 15 characters to leave room for the null terminator.
   - `H`: Unsigned short (2 bytes) for flags, combining `IFF_TUN | IFF_NO_PI`.

4. **ioctl Call**: Uses `fcntl.ioctl()` to send the `TUNSETIFF` command to the file descriptor, passing the interface request structure. This binds the file descriptor to a specific TUN interface name and configures its mode.

5. **Error Handling**: If the ioctl fails, the file descriptor is closed before raising an exception to prevent resource leaks.

**Usage Example:**
```python
fd = tun_open("tun0")
# fd is now connected to the tun0 interface
```

---

### `tun_config(name, ip)`

Configures the TUN interface with an IP address and brings it up.

**Parameters:**
- `name` (str): Name of the network interface to configure.
- `ip` (str): IP address to assign (e.g., `"10.0.0.1"`). A `/24` subnet mask is automatically appended.

**Raises:**
- `RuntimeError`: If the `ip` command fails (e.g., insufficient privileges, interface already exists).

**Implementation Details:**

This function delegates to the system's `ip` utility via `subprocess.run()`, executing two commands sequentially:

1. **Assign IP Address**:
   ```bash
   ip addr add <ip>/24 dev <name>
   ```
   Assigns the specified IP address with a 255.255.255.0 subnet mask to the interface.

2. **Bring Interface Up**:
   ```bash
   ip link set <name> up
   ```
   Activates the interface, enabling it to send and receive packets.

**Security Note:** Both commands require root privileges. The `capture_output=True` parameter suppresses stdout/stderr unless an error occurs, keeping output clean during normal operation.

**Usage Example:**
```python
tun_config("tun0", "10.0.0.1")
# tun0 now has IP 10.0.0.1/24 and is active
```

---

### `parse_ip_header(pkt)`

Parses the first 20 bytes of an IPv4 packet header and extracts key fields.

**Parameters:**
- `pkt` (bytes): Raw packet data containing at least 20 bytes of IPv4 header.

**Returns:**
- `dict` or `None`: Dictionary containing parsed header fields, or `None` if the packet is invalid or too short.

**Return Dictionary Keys:**

| Key | Type | Description |
|-----|------|-------------|
| `src` | str | Source IP address in dotted-decimal notation (e.g., `"192.168.1.1"`) |
| `dst` | str | Destination IP address in dotted-decimal notation |
| `proto` | int | Protocol number (e.g., `1` for ICMP, `6` for TCP, `17` for UDP) |
| `ttl` | int | Time-To-Live value |
| `len` | int | Total length of the IP packet (header + data) in bytes |
| `ihl` | int | Internet Header Length in bytes (minimum 20) |
| `header_bytes` | bytes | Raw bytes of the IP header (up to `ihl` bytes) |

**Implementation Details:**

1. **Length Check**: Returns `None` if the packet is shorter than 20 bytes (minimum IPv4 header size).

2. **Header Unpacking**: Uses `struct.unpack()` with format `"!BBHHHBBH4s4s"` to parse the 20-byte IPv4 header:
   - `!`: Network byte order (big-endian), as required by IP standards
   - `B`: Version + IHL (1 byte)
   - `B`: Type of Service (1 byte)
   - `H`: Total Length (2 bytes)
   - `H`: Identification (2 bytes)
   - `H`: Flags + Fragment Offset (2 bytes)
   - `B`: Time-To-Live (1 byte)
   - `B`: Protocol (1 byte)
   - `H`: Header Checksum (2 bytes)
   - `4s`: Source IP (4 bytes)
   - `4s`: Destination IP (4 bytes)

3. **Version and IHL Extraction**:
   - `version = ver_ihl >> 4`: Extracts the upper 4 bits (IP version). Must be `4` for IPv4.
   - `ihl = (ver_ihl & 0x0F) * 4`: Extracts the lower 4 bits (IHL in 32-bit words) and converts to bytes. Minimum value is 5 words = 20 bytes.

4. **Validation**: Returns `None` if the version is not 4 or if IHL indicates a header shorter than 20 bytes (malformed packet).

5. **IP Address Conversion**: Uses `socket.inet_ntoa()` to convert 4-byte binary IP addresses to human-readable dotted-decimal strings.

**IPv4 Header Structure Reference:**
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |Type of Service|          Total Length         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|      Fragment Offset    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |         Header Checksum       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Source Address                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options                    |    Padding    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Usage Example:**
```python
info = parse_ip_header(packet_data)
if info:
    print(f"From {info['src']} to {info['dst']}, protocol {info['proto']}")
```

---

### `calculate_checksum(data)`

Calculates the Internet Checksum as defined in RFC 1071.

**Parameters:**
- `data` (bytes): Byte string for which to calculate the checksum.

**Returns:**
- `int`: 16-bit checksum value (0–65535).

**Algorithm Steps:**

1. **Padding**: If the data length is odd, append a zero byte (`b'\x00'`) to ensure 16-bit word alignment.

2. **Summation**: Iterate through the data in 16-bit (2-byte) chunks:
   - Combine two consecutive bytes into a 16-bit word: `(data[i] << 8) + data[i+1]`
   - Add each word to a running sum `s`

3. **Fold Carry Bits**: While the sum exceeds 16 bits, add the carry bits back into the lower 16 bits:
   ```python
   while s >> 16:
       s = (s >> 16) + (s & 0xFFFF)
   ```
   This ensures all overflow bits are accounted for in the final sum.

4. **One's Complement**: Invert all bits of the final sum and mask to 16 bits:
   ```python
   return ~s & 0xFFFF
   ```

**RFC 1071 Compliance:** This implementation follows the standard Internet Checksum algorithm used in IP, ICMP, TCP, and UDP headers. The checksum is designed to detect errors in transmitted data.

**Usage Example:**
```python
checksum = calculate_checksum(ip_header_bytes)
# Insert checksum into header at appropriate offset
```

---

### `craft_icmp_reply(request_pkt)`

Crafts an ICMP Echo Reply packet from an ICMP Echo Request.

**Parameters:**
- `request_pkt` (bytes): Raw packet data containing an IPv4 header followed by an ICMP Echo Request.

**Returns:**
- `bytes` or `None`: Complete raw packet (IP header + ICMP header + ICMP data) for the Echo Reply, or `None` if the input is invalid or not an Echo Request.

**Implementation Details:**

#### Step 1: Validate Input
- Parses the IP header using `parse_ip_header()`.
- Checks that the protocol is ICMP (`proto == 1`).
- Ensures the packet contains at least 8 bytes of ICMP header data after the IP header.
- Verifies the ICMP type is `8` (Echo Request); otherwise returns `None`.

#### Step 2: Build New IP Header
- Copies the original IP header into a mutable `bytearray`.
- **Swaps Source and Destination Addresses**:
  - Bytes 12–15 (source IP) are replaced with the original destination IP (bytes 16–19).
  - Bytes 16–19 (destination IP) are replaced with the original source IP (bytes 12–15).
- **Resets TTL**: Sets Time-To-Live to `64` (a common default value).
- **Recalculates IP Checksum**:
  - Zeros out the checksum field (bytes 10–11).
  - Calls `calculate_checksum()` on the modified header.
  - Packs the new checksum back into bytes 10–11 using `struct.pack_into()`.

#### Step 3: Build New ICMP Packet
- Extracts ICMP data (everything after the 8-byte ICMP header).
- Parses the original ICMP header to extract:
  - `ident`: Identifier (used to match requests with replies)
  - `seq_num`: Sequence number (used to order multiple pings)
- Constructs a new ICMP Echo Reply header:
  - Type: `0` (Echo Reply)
  - Code: `0`
  - Checksum: Initially `0` (placeholder for calculation)
  - Identifier: Copied from the request
  - Sequence Number: Copied from the request
- **Recalculates ICMP Checksum**:
  - Combines the new ICMP header (with zero checksum) and the ICMP data.
  - Calls `calculate_checksum()` on this combined data.
  - Repacks the ICMP header with the correct checksum.

#### Step 4: Assemble Final Packet
Concatenates:
1. Modified IP header
2. Final ICMP header (with correct checksum)
3. Original ICMP data

**ICMP Echo Request/Reply Structure:**
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Type      |     Code      |          Checksum             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Identifier          |        Sequence Number        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             Data                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Echo Request | Echo Reply |
|-------|--------------|------------|
| Type | 8 | 0 |
| Code | 0 | 0 |
| Identifier | Preserved | Preserved |
| Sequence Number | Preserved | Preserved |
| Data | Preserved | Preserved |

**Usage Example:**
```python
reply_packet = craft_icmp_reply(incoming_ping_packet)
if reply_packet:
    os.write(tun_fd, reply_packet)
```

---

### `main()`

Entry point that orchestrates the TUN device setup and packet processing loop.

**Workflow:**

1. **Configuration**:
   - Sets interface name to `"tun0"` and IP address to `"10.0.0.1"`.

2. **Setup**:
   - Calls `tun_open()` to create the TUN device.
   - Calls `tun_config()` to assign the IP address and activate the interface.
   - Prints success message and usage hint (`ping 10.0.0.1`).

3. **Packet Processing Loop**:
   - Reads up to 65535 bytes (maximum IP packet size) from the TUN file descriptor using `os.read()`.
   - Parses the IP header using `parse_ip_header()`. Skips invalid packets.
   - **ICMP Handling** (`proto == 1`):
     - Calls `craft_icmp_reply()` to generate a reply.
     - If a valid reply is generated, writes it back to the TUN device using `os.write()` and logs the event.
   - **Other Protocols**: Logs the protocol number and source IP for educational purposes.

4. **Shutdown**:
   - Catches `KeyboardInterrupt` (Ctrl+C) to gracefully exit.
   - Closes the TUN file descriptor in the `finally` block to ensure cleanup.
   - Optionally deletes the interface (commented out by default).

**Error Handling:**
- If setup fails (e.g., insufficient privileges), prints an error message and exits early.
- Invalid or non-ICMP packets are silently skipped or logged without interrupting the loop.

**Usage:**
```bash
sudo python3 tun_icmp_responder.py
```

Then, from another terminal:
```bash
ping 10.0.0.1
```

Expected output:
```
Setting up tun0...
Success! tun0 is ready.
Try running: ping 10.0.0.1
Waiting for packets... (Press Ctrl+C to stop)
Replied to ICMP from 10.0.0.2
Replied to ICMP from 10.0.0.2
Replied to ICMP from 10.0.0.2
```

---

## Security Considerations

1. **Root Privileges Required**: Creating TUN devices and configuring network interfaces requires elevated privileges. Run with `sudo` or as root.

2. **No Input Validation Beyond Basics**: The script assumes well-formed packets. Maliciously crafted packets could potentially cause unexpected behavior. For production use, add stricter validation.

3. **No Rate Limiting**: The script responds to every ICMP Echo Request without rate limiting. This could be exploited for amplification attacks if exposed to untrusted networks.

4. **Interface Cleanup**: The script does not automatically delete the TUN interface on exit. Manually clean up with:
   ```bash
   sudo ip link delete tun0
   ```

---

## Testing

### Manual Testing

1. **Start the Script**:
   ```bash
   sudo python3 tun_icmp_responder.py
   ```

2. **Ping the Interface**:
   ```bash
   ping 10.0.0.1
   ```

3. **Verify Responses**: Observe successful ping replies and console output from the script.

4. **Test with Different Tools**:
   ```bash
   # Test with custom packet size
   ping -s 1000 10.0.0.1

   # Test with specific count
   ping -c 5 10.0.0.1
   ```

### Automated Testing Suggestions

To extend this script with unit tests:

1. **Mock `os.open` and `fcntl.ioctl`** to test `tun_open()` without requiring root privileges.
2. **Test `parse_ip_header()`** with known good and malformed packet data.
3. **Test `calculate_checksum()`** against known vectors (e.g., RFC 1071 examples).
4. **Test `craft_icmp_reply()`** by constructing synthetic ICMP Echo Requests and verifying the reply structure.

Example test vector for checksum:
```python
# RFC 1071 example
data = b'\x45\x00\x00\x3c\x1c\x46\x40\x00\x40\x06\x00\x00\xac\x10\x0a\x0a\xac\x10\x0a\x0c'
assert calculate_checksum(data) == expected_value
```

---

## Extending the Script

### Adding TCP/UDP Support

To handle other protocols:

1. Parse the transport layer header after the IP header.
2. For TCP: Parse ports, sequence numbers, flags.
3. For UDP: Parse ports and length.
4. Craft appropriate responses (e.g., TCP RST for closed ports).

### Adding Routing

To forward packets to another interface:

1. Open a second socket or TUN device.
2. Implement a routing table lookup based on destination IP.
3. Forward packets between interfaces with appropriate NAT/masquerading.

### Adding Logging

Replace `print()` statements with Python's `logging` module for structured, configurable output:

```python
import logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
logger.info(f"Replied to ICMP from {info['src']}")
```

---

## References

- [RFC 791 - Internet Protocol](https://tools.ietf.org/html/rfc791)
- [RFC 792 - Internet Control Message Protocol](https://tools.ietf.org/html/rfc792)
- [RFC 1071 - Computing the Internet Checksum](https://tools.ietf.org/html/rfc1071)
- [Linux TUN/TAP Documentation](https://www.kernel.org/doc/Documentation/networking/tuntap.txt)
- [Python struct Module](https://docs.python.org/3/library/struct.html)
- [Python fcntl Module](https://docs.python.org/3/library/fcntl.html)
