"""Stateless TCP SYN discovery.

A connect() scan waits for a timeout on every silent port. This scan sends one
SYN per address and port, then waits once for SYN-ACK (open) and RST (closed).
Unanswered ports stay silent. The send rate starts at 100,000 packets per
second and steps to 50,000, then 10,000, then 2,300 when the socket rejects
sends or a known-open canary is not seen.

Requires permission to open a raw socket (root or CAP_NET_RAW). The host must
already have a route to the targets. A container gets that route only with the
host network.
"""
from __future__ import annotations

import errno
import socket
import struct
import threading
import time
from typing import Callable

RATES = (100_000, 50_000, 10_000, 2_300)
REPLY_WAIT = 2.0
SRC_PORT = 49221
_SHRINK = {errno.ENOBUFS, errno.ENOMEM, errno.EAGAIN, errno.EWOULDBLOCK}


def checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    acc = sum(words)
    while acc >> 16:
        acc = (acc & 0xFFFF) + (acc >> 16)
    return (~acc) & 0xFFFF


def lower_rate(rate: int) -> int:
    for item in RATES:
        if item < rate:
            return item
    return RATES[-1]


def raw_ok() -> bool:
    """True when this process can send and receive raw TCP."""
    try:
        send = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        recv = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except OSError:
        return False
    send.close()
    recv.close()
    return True


def build_syn(src: bytes, dst: bytes, dst_port: int, ident: int) -> bytes:
    """One IPv4 TCP SYN from ``SRC_PORT`` to ``dst_port``."""
    tcp = struct.pack("!HHIIBBHHH", SRC_PORT, dst_port, ident, 0, 5 << 4, 0x02, 65535, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, ident & 0xFFFF, 0, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return ip + tcp


def parse_reply(data: bytes) -> tuple[str, int, str] | None:
    """(source ip, source port, 'open'|'closed') for a SYN-ACK or RST aimed at ``SRC_PORT``."""
    if len(data) < 40:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or data[9] != 6 or len(data) < ihl + 14:
        return None
    tcp = data[ihl:ihl + 14]
    sport, dport = struct.unpack("!HH", tcp[:4])
    if dport != SRC_PORT:
        return None
    flags = tcp[13]
    if flags & 0x12 == 0x12:
        state = "open"
    elif flags & 0x04:
        state = "closed"
    else:
        return None
    return socket.inet_ntoa(data[12:16]), sport, state


def _route_src(dst: str) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((dst, 1))
        return sock.getsockname()[0]
    finally:
        sock.close()


def _listen(found: dict[tuple[str, int], str], stop: threading.Event) -> None:
    recv = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    recv.settimeout(0.1)
    try:
        while not stop.is_set():
            try:
                data, _addr = recv.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            parsed = parse_reply(data)
            if parsed is not None:
                ip, port, state = parsed
                found[(ip, port)] = state
    finally:
        recv.close()


def _send(pairs: list[tuple[str, int]], src: bytes, rate: int, stop_fn: Callable[[], bool] | None,
          on_sent: Callable[[int], None] | None) -> int:
    """Send SYNs. Returns the rate that was actually used after any step-down."""
    out = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    out.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    try:
        out.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    interval = 1.0 / rate
    nxt = time.perf_counter()
    sent_addrs = 0
    last_ip = ""
    try:
        for index, (ip, port) in enumerate(pairs):
            if stop_fn is not None and stop_fn():
                break
            dst = socket.inet_aton(ip)
            packet = build_syn(src, dst, port, index + 1)
            while True:
                now = time.perf_counter()
                if now < nxt:
                    time.sleep(nxt - now)
                try:
                    out.sendto(packet, (ip, 0))
                    nxt += interval
                    break
                except OSError as exc:
                    if exc.errno in _SHRINK and rate > RATES[-1]:
                        rate = lower_rate(rate)
                        interval = 1.0 / rate
                        nxt = time.perf_counter()
                        continue
                    raise
            if ip != last_ip:
                sent_addrs += 1
                last_ip = ip
                if on_sent is not None and sent_addrs % 4096 == 0:
                    on_sent(sent_addrs)
        if on_sent is not None:
            on_sent(sent_addrs)
    finally:
        out.close()
    return rate


def sweep(
    pairs: list[tuple[str, int]],
    stop: Callable[[], bool] | None = None,
    reply_wait: float = REPLY_WAIT,
    canary: tuple[str, int] | None = None,
    on_sent: Callable[[int], None] | None = None,
) -> tuple[dict[tuple[str, int], str], int]:
    """Probe ``pairs``. Returns states for every pair and the rate used.

    One retry covers ports that stayed silent. If ``canary`` is still silent
    after the first pass, the retry is sent at the next slower rate.
    """
    if not pairs:
        return {}, RATES[0]
    src = socket.inet_aton(_route_src(pairs[0][0]))
    found: dict[tuple[str, int], str] = {}
    halt = threading.Event()
    listener = threading.Thread(target=_listen, args=(found, halt), daemon=True)
    listener.start()
    rate = RATES[0]
    try:
        rate = _send(pairs, src, rate, stop, on_sent)
        time.sleep(reply_wait)
        silent = [pair for pair in pairs if pair not in found]
        if silent and (stop is None or not stop()):
            if canary is not None and canary not in found and rate > RATES[-1]:
                rate = lower_rate(rate)
            rate = _send(silent, src, rate, stop, None)
            time.sleep(reply_wait)
    finally:
        halt.set()
        listener.join(timeout=1.0)
    states = {pair: found.get(pair, "silent") for pair in pairs}
    return states, rate
