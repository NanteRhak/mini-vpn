import socket
import struct

def create_raw_socket():
    """Create a RAW socket that cptures all traffic"""
    try:
        # AD_PACKET = link_layer, SOCK_RAW = entire socket
        # ntohs(0x0800) = Filter IPv4 only
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))
        print("RAW socket created - listening for the IPv4 traffic...")
        return sock
    except PermissionError:
        print("Error: Run with sudo to capture RAW packet")
        exit(1)

def decode_handler(packet):
    """Extract the first 20 bytes of the IP header"""
    ip_header = struct.unpack('BBHHHBBH4s4s', packet[:20])

    version_ihl = ip_header[0]
    version = version_ihl >> 4
    ihl = version_ihl & 0x0F

    ttl = ip_header[5]
    protocol = ip_header[6]
    source_ip = socket.inet_ntoa(ip_header[8])
    dest_ip = socket.inet_ntoa(ip_header[9])

    return {
        'version': version,
        'header_kength': ihl * 4,
        'ttl': ttl,
        'protocol': protocol,
        'source': source_ip,
        'dest': dest_ip
    }

def main():
    sock = create_raw_socket()

    print("Capturing 3 packets for analysis...")
    for i in range(3):
        packet, _ = sock.recvfrom(65535)
        ip_info = decode_handler(packet)
        print(f"\nPacket {i+1}: {ip_info['source']} - {ip_info['dest']}")
        print(f" Protocol: {ip_info['protocol']}, ttl: {ip_info['ttl']}")

if __name__ == '__main__':
    main()
