import os, struct, fcntl, socket, subprocess, platform

TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

def tun_open(name="tun0"):
    if platform.system() != "Linux":
        raise OSError("Only Linux TUN via /dev/net/tun supported right now")
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", name.encode()[:15], IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    return fd

def tun_config(name, ip):
    subprocess.run(["ip", "addr", "add", f"{ip}/24", "dev", name], check=True)
    subprocess.run(["ip", "link", "set", name, "up"], check=True)

def ip_info(pkt):
    if len(pkt) < 20:
        return None

    ver_ihl = pkt[0]
    version = ver_ihl >> 4

    ver_ihl, _, tot_len, _, _, ttl, proto, _, src, dst = \
            struct.unpack("!BBHHHBBH4s4s", pkt[:20])

    if tot_len == 0 or tot_len > 65365:
        return None

    return {
            'src': socket.inet_ntoa(src),
            'dst': socket.inet_ntoa(dst),
            'proto': proto,
            'ttl': ttl,
            'len': tot_len
                }

if __name__ == '__main__':
    tun = tun_open("tun0")
    tun_config("tun0", "10.0.0.1")
    print("Tun0 up, listening...")
    try:
        while True:
            pkt = os.read(tun, 65635)
            inf = ip_info(pkt)
            if inf is None:
                continue
            print(f"{inf['src']} -> {inf['dst']} proto = {inf['proto']} TTL = {inf['ttl']}  len = {inf['len']}")
    except KeyboardInterrupt:
        pass
    finally:
        os.close(tun)
