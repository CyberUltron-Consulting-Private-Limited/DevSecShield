"""Discovery sweep that can finish a /16 in minutes.

The threaded sweep holds one worker for the whole connect timeout, and it
never runs more than 64 addresses at once. A /16 on 21 ports then takes hours
when addresses stay silent. This sweep starts connects without waiting, caps
how many are in flight, and steps that cap down if the host runs out of sockets.

It has to run on a host that already has a route to the range. A container
on another network does not gain that route by existing; on the scan node it
needs the host network (``--network host``) and a high open-file limit.
"""
from __future__ import annotations

import errno
import selectors
import socket
import time
from typing import Any, Callable

from zs_scan_node.collectors.network import (
    TCP_PROTOCOLS,
    Endpoint,
    _addresses,
    _classify_open_ports,
    _ports,
    _scope_ranges,
)

# In-flight connects. 100k starts/second cannot sit in the kernel for a 2s
# timeout (that would be 200k sockets). These caps are the ladder the operator
# asked for: try the widest fan-out, then half, then smaller, if the host
# refuses more sockets. 16384 in flight at a 2s timeout is about 8,000
# completions a second, which clears 21 ports on a /16 in a few minutes.
CAPS = (16384, 8192, 4096, 2048)
CONNECT_TIMEOUT = 2.0
_SHRINK = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM}
_REFUSED = {errno.ECONNREFUSED, errno.ECONNRESET}


def lower_cap(cap: int) -> int:
    """The next smaller fan-out, or the smallest if ``cap`` is already there."""
    for item in CAPS:
        if item < cap:
            return item
    return CAPS[-1]


def _finish(sock: socket.socket, inflight: dict, sel: selectors.BaseSelector) -> str:
    """'open', 'closed', or 'silent' once a non-blocking connect has settled."""
    try:
        err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    except OSError:
        err = errno.EIO
    try:
        sel.unregister(sock)
    except (KeyError, ValueError):
        pass
    inflight.pop(sock, None)
    sock.close()
    if err == 0:
        return "open"
    if err in _REFUSED:
        return "closed"
    return "silent"


def sweep_connects(
    pairs: list[tuple[str, int]],
    timeout: float,
    cap: int,
    stop: Callable[[], bool] | None = None,
) -> tuple[dict[tuple[str, int], str], int]:
    """Probe every ``(ip, port)``. Returns states and the cap that survived.

    ``stop`` True ends the sweep early; pairs not started are absent from the
    result. Socket-exhaustion errors step ``cap`` down and keep going.
    """
    states: dict[tuple[str, int], str] = {}
    if not pairs:
        return states, cap
    pending = list(pairs)
    index = 0
    inflight: dict[socket.socket, tuple[str, int, float]] = {}
    sel = selectors.DefaultSelector()
    try:
        while index < len(pending) or inflight:
            if stop is not None and stop():
                break
            now = time.monotonic()
            while index < len(pending) and len(inflight) < cap:
                ip, port = pending[index]
                family = socket.AF_INET6 if ":" in ip else socket.AF_INET
                try:
                    sock = socket.socket(family, socket.SOCK_STREAM)
                    sock.setblocking(False)
                    err = sock.connect_ex((ip, port))
                except OSError as exc:
                    if exc.errno in _SHRINK and cap > CAPS[-1]:
                        cap = lower_cap(cap)
                        continue
                    states[(ip, port)] = "silent"
                    index += 1
                    continue
                index += 1
                if err == 0:
                    sock.close()
                    states[(ip, port)] = "open"
                    continue
                if err in _REFUSED:
                    sock.close()
                    states[(ip, port)] = "closed"
                    continue
                if err in _SHRINK and cap > CAPS[-1]:
                    sock.close()
                    cap = lower_cap(cap)
                    index -= 1
                    continue
                if err not in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK):
                    sock.close()
                    states[(ip, port)] = "silent"
                    continue
                inflight[sock] = (ip, port, now)
                sel.register(sock, selectors.EVENT_WRITE)
            if not inflight:
                continue
            waited = sel.select(timeout=0.05)
            now = time.monotonic()
            ready = {key.fileobj for key, _mask in waited}
            for sock in list(inflight):
                ip, port, started = inflight[sock]
                if sock in ready:
                    states[(ip, port)] = _finish(sock, inflight, sel)
                elif now - started >= timeout:
                    try:
                        sel.unregister(sock)
                    except (KeyError, ValueError):
                        pass
                    inflight.pop(sock, None)
                    sock.close()
                    states[(ip, port)] = "silent"
    finally:
        for sock in list(inflight):
            ip, port, _started = inflight[sock]
            states.setdefault((ip, port), "silent")
            try:
                sel.unregister(sock)
            except (KeyError, ValueError):
                pass
            sock.close()
        sel.close()
    return states, cap


def run_fast_discovery(ctx: Any, scope: dict) -> str | None:
    """Discovery-only sweep. One retry for addresses that stayed silent, and
    only when at least one address answered (a fully silent range is not
    scanned twice: the retry cannot learn more, and it would spend the budget).
    """
    ports = [p for p in _ports(scope) if p["protocol"] in TCP_PROTOCOLS]
    ranges = _scope_ranges(scope)
    if not ranges:
        return "no ranges in scope"
    addresses = [(ip, mode) for ip, mode in _addresses(ctx, ranges)]
    resume = max(0, int(scope.get("resume_done") or 0))
    if resume:
        addresses = addresses[resume:]
    total = resume + len(addresses)
    ctx.set_progress_total(total)
    if resume:
        ctx.address_done(resume)
    if not ports:
        for ip, _mode in addresses:
            ctx.outcome(ip, "ok", started=time.monotonic(), assets=0)
            ctx.address_done()
        return "0 open endpoints"

    cap = CAPS[0]
    open_endpoints = 0
    use_syn = False
    try:
        from zs_scan_node.collectors import synscan

        use_syn = synscan.raw_ok()
    except OSError:
        use_syn = False

    def stop() -> bool:
        return bool(ctx.should_stop(network=True))

    def _probe(pairs: list[tuple[str, int]], current: int, should_stop: Callable[[], bool]):
        nonlocal cap
        if use_syn:
            from zs_scan_node.collectors import synscan

            states, _rate = synscan.sweep(pairs, stop=should_stop)
            return states, current
        states, cap = sweep_connects(pairs, CONNECT_TIMEOUT, current, should_stop)
        return states, cap

    def one_pass(rows: list[tuple[str, str]], count_skips: bool) -> dict[str, list[tuple[dict, str]]]:
        nonlocal cap
        pairs: list[tuple[str, int]] = []
        allowed: list[tuple[str, str]] = []
        for ip, mode in rows:
            if stop():
                if count_skips:
                    ctx.outcome(ip, ctx.should_stop(network=True) or "skipped_deadline")
                    ctx.address_done()
                continue
            entry = ctx.never_scan.match_ip(ip)
            if entry is not None:
                if count_skips:
                    ctx.outcome(ip, "skipped_never_scan", started=time.monotonic())
                    ctx.address_done()
                continue
            allowed.append((ip, mode))
            for p in ports:
                pairs.append((ip, p["port"]))
        states, cap = _probe(pairs, cap, stop)
        by_ip: dict[str, list[tuple[dict, str]]] = {}
        for ip, _mode in allowed:
            by_ip[ip] = [(p, states.get((ip, p["port"]), "silent")) for p in ports]
        return by_ip

    first = one_pass(addresses, True)
    answered = {
        ip for ip, rows in first.items()
        if any(state in ("open", "closed") for _p, state in rows)
    }
    silent_ips = [ip for ip, rows in first.items() if ip not in answered]
    if silent_ips and (use_syn or answered) and not stop():
        second = one_pass([(ip, "full") for ip in silent_ips], False)
        first.update(second)

    for ip, _mode in addresses:
        rows = first.get(ip)
        if rows is None:
            continue
        open_eps = [
            Endpoint(ip, p["port"], p["protocol"], p["label"])
            for p, state in rows if state == "open"
        ]
        host_meta: dict[str, Any] = _classify_open_ports(open_eps) if open_eps else {}
        for ep in open_eps:
            facts = {"port": ep.port, "protocol": ep.protocol, "label": ep.label, **host_meta}
            ctx.emit(
                "open_port", ip, ep.where, name=f"{ep.label or ep.protocol} {ep.where}",
                protocol=ep.protocol, facts=facts,
            )
        ctx.outcome(ip, "ok", started=time.monotonic(), assets=len(open_eps))
        ctx.address_done()
        open_endpoints += len(open_eps)
    return f"{open_endpoints} open endpoints"
