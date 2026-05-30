import os, struct, fcntl, socket, subprocess, platform

TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

def tun_open(name="tun0"):
    if platform.system() != "Linux":
        raise OSError("Linux only")
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", name.encode()[:15], IFF_TUN |IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    return fd

def tun_config(name, ip):
    subprocess.run(["ip", "addr", "add", f"{ip}/24", "dev", name], check=True)
    subprocess.run(["ip", "link", "set", name, "up"], check=True)

def ip_info(pkt):
    if len(pkt) < 20:
        return None
    version = pkt[0] >> 4
    if version != 4:
        return None
    ver_ihl, _, tot_len, _, _, ttl, proto, _, src, dst = \
            struct.unpack("!BBHHHBBH4s4s", pkt[:20])
    if tot_len < 20:
        return None
    return {
        'src': socket.inet_ntoa(src),
        'dst': socket.inet_ntoa(dst),
        'proto': proto,
        'ttl': ttl,
        'len': tot_len,
        'ihl': (ver_ihl & 0x0F) * 4
            }

def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFF)
    s += s >> 16
    return -s & 0xFFFF

def ip_checksum(ip_header):
    return checksum(ip_header[:20])

def craft_icmp_reply(request):
    if len(request) < 28:
        return None

    ip_hdr = request[:20]
    ver_ihl, _, tot_len, _, _, ttl, proto, ip_csum, src, dst = \
           struct.unpack("!BBHHHBBH4s4s", ip_hdr)
    if proto != 1:
        return None

    icmp_start = (ver_ihl & 0x0F) * 4
    icmp_hdr = request[icmp_start:icmp_start+8]
    icmp_type, code, icmp_csum, id_, seq = struct.unpack("!BBHHH", icmp_hdr)

    if icmp_type != 8:
        return None

    reply_ip = bytearray(ip_hdr)
    reply_ip[12:16] = dst
    reply_ip[16:20] = src
    reply_ip[8] = 64

    reply_ip[10:12] = b'\x00\x00'
    
    new_ip_csum = ip_checksum(bytes(reply_ip[:20]))
    reply_ip[10:12] = struct.pack("!H", new_ip_csum)


    icmp_data = request[icmp_start+8:]
    new_icmp = struct.pack("!BBH", 0, 0, 0) + struct.pack("!H", id_) + \
            struct.pack("!H", seq) + icmp_data

    new_icmp_csum = checksum(new_icmp)
    new_icmp = struct.pack("!BBH", 0, 0, new_icmp_csum) + \
            struct.pack("!HH", id_, seq) + icmp_data

    return bytes(reply_ip) + new_icmp

def main():
    tun = tun_open("tun0")
    tun_config("tun0", "10.0.0.1")
    print("tun0 ready - ping 10.0.0.1 to test")

    try:
        while True:
            pkt = os.read(tun, 65535)
            info = ip_info(pkt)
            if info is None:
                continue

            if info['proto'] == 1 and len(pkt) >= 28:
                reply = craft_icmp_reply(pkt)
                if reply:
                    os.write(tun, reply)
                    print(f"Reply: {info['src']} - {info['dst']}")
                else:
                    print(f"forward: {info['src']} - {info['dst']} proto={info['proto']}")
    except KeyboardInterrupt:
        pass
    finally:
        os.close(tun)

if __name__ == "__main__":
    main()
