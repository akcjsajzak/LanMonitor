"""Port sets, in nmap's own "22,80,8000-8100" notation."""


def parse(spec: str) -> set[int]:
    ports: set[int] = set()
    for part in filter(None, spec.split(",")):
        first, _, last = part.partition("-")
        ports.update(range(int(first), int(last or first) + 1))
    return ports


def compact(ports: set[int]) -> str:
    """Inverse of `parse`, collapsing runs so that all 65k ports become "1-65535"."""
    runs: list[list[int]] = []
    for port in sorted(ports):
        if runs and port == runs[-1][1] + 1:
            runs[-1][1] = port
        else:
            runs.append([port, port])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in runs)


def nmap_arg(ports: set[tuple[str, int]]) -> str:
    """{("tcp", 22), ("udp", 53)} -> "T:22,U:53", for nmap's -p option."""
    parts = []
    for letter, proto in (("T", "tcp"), ("U", "udp")):
        numbers = {port for p, port in ports if p == proto}
        if numbers:
            parts.append(f"{letter}:{compact(numbers)}")
    return ",".join(parts)
