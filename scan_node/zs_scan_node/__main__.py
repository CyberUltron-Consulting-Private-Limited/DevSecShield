import os
import sys

from zs_scan_node.agent import main


def _syn_selftest() -> bool:
    """One-shot port check used to prove the compiled binary. Not used in normal enrollment."""
    raw = os.environ.get("ZS_SYN_TARGETS", "").strip()
    cidr = os.environ.get("ZS_SYN_CIDR", "").strip()
    if not raw and not cidr:
        return False
    from zs_scan_node.collectors.synscan import sweep

    pairs: list[tuple[str, int]] = []
    if cidr:
        import ipaddress

        ports = [int(item) for item in os.environ.get("ZS_SYN_PORTS", "443").split(",") if item]
        network = ipaddress.ip_network(cidr, strict=False)
        hosts = list(network.hosts()) if network.num_addresses > 2 else [network.network_address]
        pairs.extend((str(ip), port) for ip in hosts for port in ports)
    for item in filter(None, raw.split(",")):
        ip, port = item.rsplit(":", 1)
        pairs.append((ip, int(port)))
    canary = None
    raw_canary = os.environ.get("ZS_SYN_CANARY", "").strip()
    if raw_canary:
        ip, port = raw_canary.rsplit(":", 1)
        canary = (ip, int(port))
    states, rate = sweep(pairs, reply_wait=2.0, canary=canary)
    open_pairs = [(ip, port) for (ip, port), state in states.items() if state == "open"]
    print(f"pairs={len(pairs)} rate={rate} open={len(open_pairs)}", flush=True)
    for ip, port in sorted(open_pairs):
        print(f"{ip}:{port} open", flush=True)
    sys.exit(0 if open_pairs else 1)


if not _syn_selftest():
    main()
