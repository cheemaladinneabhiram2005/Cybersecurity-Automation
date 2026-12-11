import re
import socket


def validate_target(target):
    if re.fullmatch(r"[A-Za-z0-9.-]+", target) is None:
        raise ValueError("Target must be a hostname or IPv4/IPv6 address.")
    if len(target) > 253:
        raise ValueError("Target is too long.")
    if target.startswith(("0.", "127.", "169.254.", "224.", "255.")):
        raise ValueError("This target is not allowed.")
    return target


def parse_ports(value):
    ports = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = (int(item) for item in part.split("-", 1))
            if start > end or end - start > 99:
                raise ValueError("Port ranges may contain at most 100 ports.")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if not ports or len(ports) > 100:
        raise ValueError("Provide between 1 and 100 ports.")
    if any(port < 1 or port > 65535 for port in ports):
        raise ValueError("Ports must be between 1 and 65535.")
    return sorted(ports)


def scan_ports_with_progress(target, port_expression, timeout=0.25):
    target = validate_target(target)
    addresses = socket.getaddrinfo(target, None)
    address = addresses[0][4][0]
    ports = parse_ports(port_expression)
    for completed, port in enumerate(ports, start=1):
        sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET,
                             socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            is_open = sock.connect_ex((address, port)) == 0
        except OSError:
            is_open = False
        finally:
            sock.close()
        service = "unknown"
        if is_open:
            try:
                service = socket.getservbyport(port)
            except OSError:
                service = "unknown"
        yield completed, len(ports), {"port": port, "open": is_open, "service": service}


def scan_ports(target, port_expression, timeout=0.25):
    return [
        result
        for _, _, result in scan_ports_with_progress(target, port_expression, timeout)
    ]
