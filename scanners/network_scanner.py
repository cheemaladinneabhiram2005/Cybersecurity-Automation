import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor


def discover_hosts(cidr):
    network = ipaddress.ip_network(cidr, strict=False)
    if network.prefixlen < 24:
        raise ValueError("For safety, discovery is limited to /24 or smaller networks.")
    if network.is_private is False:
        raise ValueError("Only private RFC 1918 networks may be scanned.")

    def probe(address):
        address = str(address)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.08)
        try:
            open_port = sock.connect_ex((address, 80)) == 0
        except OSError:
            open_port = False
        sock.close()
        if open_port:
            try:
                name = socket.gethostbyaddr(address)[0]
            except OSError:
                name = "Unknown"
            return {"address": address, "hostname": name}
        return None

    with ThreadPoolExecutor(max_workers=64) as executor:
        return [host for host in executor.map(probe, network.hosts()) if host]
