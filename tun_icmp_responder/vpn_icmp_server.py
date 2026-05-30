import os
import struct
import fcntl
import socket
import subprocess
import platform

# --- Constants ---
TUNSETIFF = 0x400454ca
IFF_TUN   = 0x0001
IFF_NO_PI = 0x1000

def tun_open(name="tun0"):
    """
    Opens a TUN device in layer 3 mode (IP packets only, no Ethernet headers).
    Returns the file descriptor.
    """
    if platform.system() != "Linux":
        raise OSError("This script requires Linux.")

    # Open the TUN device driver
    fd = os.open("/dev/net/tun", os.O_RDWR)
    
    # Prepare the interface request structure
    # 16s = 16-byte string (interface name), H = unsigned short (flags)
    ifr = struct.pack("16sH", name.encode()[:15], IFF_TUN | IFF_NO_PI)
    
    # Perform the ioctl call to create/bind the interface
    try:
        fcntl.ioctl(fd, TUNSETIFF, ifr)
    except Exception as e:
        os.close(fd)
        raise OSError(f"Failed to configure TUN interface: {e}")
        
    return fd

def tun_config(name, ip):
    """
    Configures the TUN interface with an IP address and brings it up.
    Requires root privileges.
    """
    try:
        # Assign IP address with /24 subnet mask
        subprocess.run(
            ["ip", "addr", "add", f"{ip}/24", "dev", name], 
            check=True, 
            capture_output=True
        )
        # Bring the interface up
        subprocess.run(
            ["ip", "link", "set", name, "up"], 
            check=True, 
            capture_output=True
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Failed to configure interface {name}: {e.stderr.decode()}")

def parse_ip_header(pkt):
    """
    Parses the first 20 bytes of an IPv4 packet.
    Returns a dictionary of header fields or None if invalid.
    """
    if len(pkt) < 20:
        return None

    # Unpack the standard 20-byte IPv4 header
    # ! = Network byte order (Big Endian)
    # B = unsigned char, H = unsigned short, 4s = 4-byte string
    ver_ihl, tos, tot_len, ident, flags_frag, ttl, proto, checksum, src, dst = \
        struct.unpack("!BBHHHBBH4s4s", pkt[:20])

    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4  # Internet Header Length in bytes

    if version != 4 or ihl < 20:
        return None

    return {
        'src': socket.inet_ntoa(src),
        'dst': socket.inet_ntoa(dst),
        'proto': proto,
        'ttl': ttl,
        'len': tot_len,
        'ihl': ihl,
        'header_bytes': pkt[:ihl]
    }

def calculate_checksum(data):
    """
    Calculates the Internet Checksum (RFC 1071) for a given byte string.
    """
    if len(data) % 2 != 0:
        data += b'\x00'  # Pad with zero if odd length
    
    # Sum all 16-bit words
    s = 0
    for i in range(0, len(data), 2):
        w = (data[i] << 8) + data[i+1]
        s += w
    
    # Add carry bits back into the sum
    while s >> 16:
        s = (s >> 16) + (s & 0xFFFF)
    
    # One's complement
    return ~s & 0xFFFF

def craft_icmp_reply(request_pkt):
    """
    Crafts an ICMP Echo Reply from an ICMP Echo Request.
    Swaps Source/Dest IPs, changes ICMP Type 8 -> 0, recalculates checksums.
    """
    ip_info = parse_ip_header(request_pkt)
    if not ip_info or ip_info['proto'] != 1: # Protocol 1 is ICMP
        return None

    ihl = ip_info['ihl']
    icmp_hdr_start = ihl
    icmp_hdr_end = ihl + 8
    
    if len(request_pkt) < icmp_hdr_end:
        return None

    # --- 1. Parse ICMP Header ---
    icmp_type, code, chksum, ident, seq_num = struct.unpack(
        "!BBHHH", request_pkt[icmp_hdr_start:icmp_hdr_end]
    )

    # Only reply to Echo Requests (Type 8)
    if icmp_type != 8:
        return None

    # --- 2. Build New IP Header ---
    # Copy original header
    new_ip_hdr = bytearray(request_pkt[:ihl])
    
    # Swap Source and Destination
    new_ip_hdr[12:16] = ip_info['header_bytes'][16:20] # New Src = Old Dst
    new_ip_hdr[16:20] = ip_info['header_bytes'][12:16] # New Dst = Old Src
    
    # Reset TTL (optional, but good practice)
    new_ip_hdr[8] = 64
    
    # Zero out checksum field before calculation
    new_ip_hdr[10:12] = b'\x00\x00'
    
    # Calculate new IP checksum
    new_ip_chksum = calculate_checksum(bytes(new_ip_hdr))
    struct.pack_into("!H", new_ip_hdr, 10, new_ip_chksum)

    # --- 3. Build New ICMP Packet ---
    # ICMP Data is everything after the 8-byte ICMP header
    icmp_data = request_pkt[icmp_hdr_end:]
    
    # Construct ICMP Echo Reply (Type 0)
    # Keep same Identifier and Sequence Number
    new_icmp_hdr = struct.pack("!BBHHH", 
        0,      # Type: Echo Reply
        0,      # Code
        0,      # Checksum (zeroed for calc)
        ident, 
        seq_num
    )
    
    # Calculate ICMP Checksum over Header + Data
    icmp_full = new_icmp_hdr + icmp_data
    new_icmp_chksum = calculate_checksum(icmp_full)
    
    # Pack final ICMP header with correct checksum
    final_icmp_hdr = struct.pack("!BBHHH", 
        0, 
        0, 
        new_icmp_chksum, 
        ident, 
        seq_num
    )

    return bytes(new_ip_hdr) + final_icmp_hdr + icmp_data

def main():
    INTERFACE_NAME = "tun0"
    IP_ADDRESS = "10.0.0.1"

    print(f"Setting up {INTERFACE_NAME}...")
    try:
        tun_fd = tun_open(INTERFACE_NAME)
        tun_config(INTERFACE_NAME, IP_ADDRESS)
    except Exception as e:
        print(f"Error: {e}")
        print("Note: This script requires root privileges (sudo).")
        return

    print(f"Success! {INTERFACE_NAME} is ready.")
    print(f"Try running: ping {IP_ADDRESS}")
    print("Waiting for packets... (Press Ctrl+C to stop)")

    try:
        while True:
            # Read packet from TUN device
            pkt = os.read(tun_fd, 65535)
            
            info = parse_ip_header(pkt)
            if not info:
                continue

            # Handle ICMP (Ping)
            if info['proto'] == 1:
                reply = craft_icmp_reply(pkt)
                if reply:
                    os.write(tun_fd, reply)
                    print(f"Replied to ICMP from {info['src']}")
                else:
                    # Not an echo request, or malformed
                    pass 
            else:
                # For educational purposes, just log other traffic
                print(f"Received non-ICMP packet (Proto {info['proto']}) from {info['src']}")

    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        os.close(tun_fd)
        # Optional: Clean up interface
        # subprocess.run(["ip", "link", "delete", INTERFACE_NAME], check=False)

if __name__ == "__main__":
    main()
