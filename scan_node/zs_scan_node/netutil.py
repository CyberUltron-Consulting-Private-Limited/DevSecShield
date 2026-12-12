"""Targets, the never-scan list and rate limits.

* Target lines (IP, CIDR, ``a-b`` range, hostname) are expanded lazily and de-duplicated by IP.
* A hostname is resolved once and the node connects only to an address it checked (no second lookup, so DNS
  rebinding cannot redirect it).  The never-scan list applies to the whole name: if the name, or ANY address it
  resolves to, is on the list, the name is skipped (a dual-stack host listed by its IPv4 address is not scanned
  over IPv6).  An IP literal is checked as itself; CIDR and ``a-b`` ranges are checked address by address.
* One name is one host for the whole job (#17): every name a job resolves is recorded on its list (``NeverScan.learn``)
  and, when the name or one of its addresses is listed, ALL its addresses are refused wherever the job meets them
  (an IP target, a range, a range sweep: ``Tied``).  A range carries no names and the node does no PTR lookups, so an
  address of a host listed by its other address is recognised only through a name the job resolved (README).
* The never-scan list can change while a job runs (heartbeat); ``NeverScan.update`` swaps it atomically.
* Entries: an address, a CIDR, an ``a-b`` range (IPv4 or IPv6) or a host name.  IPv4-mapped entries count as their
  IPv4 addresses.  A host name entry is matched by name AND by every address it resolves to from the node, so a
  listed host is not reached by its short name, a CNAME, an address target or a range sweep either.
* Listed host names are looked up by ONE resolver per node process (``NameResolver``), on a few background threads:
  never on a job's claim or watcher thread, never more than LOOKUP_WORKERS lookups at once however long they hang.
* Fail closed: while a listed host name has no known address (its lookup is pending, hangs, fails or answers "no such
  name"), the node cannot tell which address is that host, so it scans no address at all; each target is skipped
  as ``skipped_never_scan`` with a reason that names the host name.  A newly listed name is waited for, on the job's
  own thread, for at most NAME_LOOKUP_S first, so a normal lookup costs no target.
* A listed name that is loopback by definition (``localhost``, ``*.localhost``, the hosts files' loopback aliases:
  LOOPBACK_NAMES) blocks 127.0.0.0/8 and ::1 and nothing else: it is never looked up and never holds a target.
* Never scanned whatever the list says: the unspecified addresses 0.0.0.0/8 and :: (a connection to them reaches the
  node itself; DNS sinkholes answer 0.0.0.0).  An IPv4-mapped (::ffff:a.b.c.d) or NAT64 (64:ff9b::/96, RFC 6052)
  IPv6 address is also checked as the IPv4 address it reaches.
"""
from __future__ import annotations

import collections
import heapq
import ipaddress
import socket
import threading
import weakref
import time
from dataclasses import dataclass
from typing import Iterable, Iterator, Self
from urllib.parse import urlsplit

from zs_scan_node import idn

MAX_EXPANDED = 262_144
_UNSPECIFIED_NETS = (ipaddress.ip_network("0.0.0.0/8"), ipaddress.ip_network("::/128"))
UNSPECIFIED = "unspecified address"  # what match_ip answers for 0.0.0.0/8 and ::
_MAPPED = ipaddress.ip_network("::ffff:0:0/96")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Listed host names: a job waits at most NAME_LOOKUP_S (on its own thread) for a newly listed name's first answer;
# the resolver looks a name up again NAME_REFRESH_S after an answer and NAME_RETRY_S after a failure.
NAME_LOOKUP_S = 15.0
NAME_REFRESH_S = 300.0
NAME_RETRY_S = 60.0
LOOKUP_WORKERS = 8  # lookups in flight at most, node-wide (a hung getaddrinfo cannot be cancelled, only capped)
# A job starting to list a name gets a lookup that started at most FRESH_S before it (jobs claimed together share one).
FRESH_S = 5.0
# Answers that are no host's address: what DNS sinkholes and RPZ policies return (0.0.0.0, ::), multicast, broadcast.
_NO_HOST_NETS = _UNSPECIFIED_NETS + (ipaddress.ip_network("224.0.0.0/4"), ipaddress.ip_network("255.255.255.255/32"),
                                     ipaddress.ip_network("ff00::/8"))
# Loopback is no remote host's address either: the node runs in its own network namespace (docker run, the Helm pod,
# the AMI/OVA wrapper), and hosts-file blocklists answer 127.0.0.1.  An answer of only loopback (with or without the
# above) is no usable address; in a mixed answer the loopback addresses are blocked along with the real ones.
_LOOPBACK_NETS = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
# Names that are loopback by definition, so their loopback answer is the truth, not a blocklist's: RFC 6761 section 6.3
# (localhost and every name under .localhost) and the loopback aliases of the default hosts files (Debian/Ubuntu,
# Docker and Kubernetes: ip6-*; RHEL, Fedora and Amazon Linux: the localhost4/6 and .localdomain ones).  Listed, such a
# name blocks the loopback addresses in every form and is never looked up, so it never holds a target.  The backend
# keeps the same set (backend/utilities/cbom_sources/targets.py; backend/tests/test_never_scan_node_agreement.py
# compares them, and the UI's copy).
LOOPBACK_NAMES = frozenset({"localhost", "ip6-localhost", "ip6-loopback", "localhost.localdomain", "localhost4",
                            "localhost4.localdomain4", "localhost6", "localhost6.localdomain6"})


class BadName(socket.gaierror):
    """A host name IDNA 2008 refuses (``strerror`` names it and says why); never looked up (CB-09)."""


def a_label(host: str) -> str:
    """The IDNA 2008 A-label of a host name (what is looked up, compared and sent as SNI; Python's own codec, which
    getaddrinfo and ssl use for a Unicode name, is IDNA 2003: ``faß.lab`` would become ``fass.lab``).  Raises
    BadName."""
    text = str(host or "").strip().rstrip(".")
    try:
        return idn.to_a_label(text)
    except idn.IdnError as exc:
        raise BadName(socket.EAI_NONAME, f"{text} {exc}") from None


def host_key(name: str) -> str:
    """A host name as the never-scan list compares it: its A-label (lower-cased as it is when it has none)."""
    try:
        return a_label(name)
    except BadName:
        return str(name or "").strip().rstrip(".").lower()


def is_loopback_name(name: str) -> bool:
    """Whether a host name is loopback by definition (LOOPBACK_NAMES, or a name under .localhost)."""
    name = str(name).strip().lower().rstrip(".")
    return name in LOOPBACK_NAMES or name.endswith(".localhost")


def ip_text(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """The one text form of an address on the node (target labels, reasons, de-duplication): RFC 5952, with an
    IPv4-mapped address's IPv4 part dotted (section 5: ::ffff:127.0.0.9), which is how getaddrinfo answers.  str()
    alone is not stable for those: CPython 3.12.3 and older print ::ffff:7f00:9, 3.12.16 and 3.13 ::ffff:127.0.0.9."""
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return f"::ffff:{addr.ipv4_mapped}" + (f"%{addr.scope_id}" if addr.scope_id else "")
    return str(addr)


def _reaches(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple:
    """The address, plus the IPv4 address that an IPv4-mapped or NAT64 (64:ff9b::/96) IPv6 address reaches.  A zone
    (fe80::1%eth0) is dropped: it names the interface, not another host."""
    if addr.version == 6:
        if addr.scope_id:
            addr = ipaddress.IPv6Address(int(addr))
        if addr.ipv4_mapped is not None:
            return addr, addr.ipv4_mapped
        if addr in _NAT64:
            return addr, ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return (addr,)


def _v4_if_mapped(addr):
    return addr.ipv4_mapped if addr.version == 6 and addr.ipv4_mapped is not None else addr


def _without_zone(net):
    """fe80::1%eth0/128 -> fe80::1/128: a zone names the interface, not another host."""
    if net.version == 6 and net.network_address.scope_id:
        return ipaddress.IPv6Network((int(net.network_address), net.prefixlen))
    return net


def _parse_entry(text: str) -> tuple[list, str] | None:
    """(networks, canonical label) for an address, CIDR or ``a-b`` range entry (IPv4-mapped ones as IPv4; an IPv6
    address may be in brackets or carry a zone, even one with a dash: fe80::1%br-ab12); None for anything else, which
    is a host name entry."""
    try:
        net = _without_zone(ipaddress.ip_network(text.strip("[]"), strict=False))
    except ValueError:
        net = None
    try:
        if net is None and "/" not in text and "-" in text:
            first, last = (_v4_if_mapped(ipaddress.ip_address(p.strip().strip("[]"))) for p in text.split("-", 1))
            if first.version == last.version and last < first:  # the backend refuses these; here, never fail open
                first, last = last, first
            nets = [_without_zone(n) for n in ipaddress.summarize_address_range(first, last)]
            return nets, f"{nets[0].network_address}-{nets[-1].broadcast_address}"
    except (ValueError, TypeError):  # TypeError: the two ends of a range are not the same IP version
        return None
    if net is None:
        return None
    if net.version == 6 and net.prefixlen >= 96 and net.subnet_of(_MAPPED):
        net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}")
    return [net], str(net.network_address) if net.num_addresses == 1 else str(net)


class NameResolver:
    """Looks up the never-scan host names of every job on this node, on at most LOOKUP_WORKERS daemon threads named
    ``zs-never-dns-N``.  A lookup that hangs holds its thread and nothing else, so no more than LOOKUP_WORKERS lookups
    are ever outstanding, whatever the DNS does, and no job's claim or watcher thread ever waits for one.  Due names
    are taken in the order they became due, never-tried names first, so names that hang go to the back once they
    return and cannot keep the others from being looked up.  A name is looked up while some job lists it: when a job
    starts listing it (unless a lookup started less than FRESH_S before), NAME_REFRESH_S after an answer,
    NAME_RETRY_S after a failure, and again soon when a job's list changes.

    An answer is the host's addresses only when it has a usable one: 0.0.0.0/8, ::, multicast and broadcast addresses
    (and their IPv4-mapped and NAT64 forms) are what DNS sinkholes and RPZ policies answer, not the address of any
    host, so they are dropped; loopback addresses are no remote host's either (blocklists answer 127.0.0.1).  An
    answer with nothing else is a failure (``why`` says what it answered); a usable answer keeps its loopback
    addresses blocked too."""

    def __init__(self, workers: int | None = None) -> None:
        self._cond = threading.Condition()
        self._max_workers = max(1, int(workers or LOOKUP_WORKERS))
        self._threads: list[threading.Thread] = []
        self._refs: dict[str, int] = {}  # name -> how many job lists carry it
        self._addrs: dict[str, frozenset] = {}  # name -> the usable addresses of its latest usable answer
        self._answer_started: dict[str, float] = {}  # name -> when its latest finished lookup started (monotonic)
        self._why: dict[str, str] = {}  # name -> what its latest lookup answered, when that was no usable address
        self._due: dict[str, float] = {}  # name -> when it is due next (monotonic)
        self._queue: list[tuple[float, int, str]] = []  # heap of (due, order, name); stale rows are skipped
        self._order = 0
        self._busy: dict[str, float] = {}  # name -> when its lookup in flight started
        self._again: set[str] = set()  # names to look up again as soon as their lookup in flight returns
        self._closed = False
        self.generation = 0  # bumped by every answer: a NeverScan merges answers only when it moved

    # -------------------------------------------------------------- what jobs call (never waits for DNS)
    def acquire(self, names: Iterable[str]) -> None:
        with self._cond:
            for name in names:
                self._refs[name] = self._refs.get(name, 0) + 1
                if self._refs[name] == 1:
                    self._schedule(name, 0.0)
            while len(self._threads) < self._max_workers and not self._closed:
                thread = threading.Thread(target=self._work, name=f"zs-never-dns-{len(self._threads) + 1}",
                                          daemon=True)
                self._threads.append(thread)
                thread.start()
            self._cond.notify_all()

    def release(self, names: Iterable[str]) -> None:
        """Give back one reference to each name (a name this resolver does not hold is ignored)."""
        with self._cond:
            for name in list(names):
                if name not in self._refs:
                    continue
                left = self._refs[name] - 1
                if left > 0:
                    self._refs[name] = left
                    continue
                for table in (self._refs, self._addrs, self._answer_started, self._why, self._due):
                    table.pop(name, None)
                self._again.discard(name)

    def want_fresh(self, names: Iterable[str], since: float) -> None:
        """A job starts listing these names at ``since``: make sure each gets a lookup that starts no earlier than
        ``since - FRESH_S`` (jobs starting together share one), without waiting for it."""
        with self._cond:
            now = time.monotonic()
            for name in names:
                if name not in self._refs:
                    continue
                if name in self._busy:
                    if self._busy[name] < since - FRESH_S:
                        self._again.add(name)  # the lookup in flight is too old for this job: one more after it
                    continue
                started = self._answer_started.get(name)
                if (started is None or started < since - FRESH_S) and self._due.get(name, now + 1) > now:
                    self._schedule(name, 0.0)
            self._cond.notify_all()

    def look_up_soon(self, names: Iterable[str]) -> None:
        """A job's list changed: look these (already listed) names up again now."""
        with self._cond:
            for name in names:
                if name in self._refs and name not in self._busy:
                    self._schedule(name, 0.0)
            self._cond.notify_all()

    def answers(self, names: Iterable[str]) -> dict[str, tuple[frozenset, float | None, str | None]]:
        """name -> (usable addresses of its latest usable answer, when its latest finished lookup started or None,
        what that lookup answered when it was no usable address)."""
        with self._cond:
            return {n: (self._addrs.get(n, frozenset()), self._answer_started.get(n), self._why.get(n))
                    for n in names}

    def wait_fresh(self, since_by_name: dict[str, float], deadline: float) -> None:
        """Wait (on the caller's thread) until each name has a finished lookup that started no earlier than its
        ``since - FRESH_S``, or until ``deadline``."""
        with self._cond:
            while not self._closed:
                fresh = FRESH_S
                if not any(n in self._refs and self._answer_started.get(n, -1e18) < since - fresh
                           for n, since in since_by_name.items()):
                    return
                left = deadline - time.monotonic()
                if left <= 0:
                    return
                self._cond.wait(left)

    def close(self) -> None:
        """Stop the workers (tests): idle ones at once, one in a lookup when that lookup returns."""
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    # -------------------------------------------------------------- workers
    def _schedule(self, name: str, due: float) -> None:  # with the lock held
        self._due[name] = due
        self._order += 1
        heapq.heappush(self._queue, (due, self._order, name))

    def _next(self) -> tuple[str | None, float]:  # with the lock held: (a due name, or None and how long to wait)
        while self._queue:
            due, _order, name = self._queue[0]
            if self._due.get(name) != due or name in self._busy:  # stale row, or released, or being looked up
                heapq.heappop(self._queue)
                continue
            now = time.monotonic()
            if due > now:
                return None, due - now
            heapq.heappop(self._queue)
            return name, 0.0
        return None, 60.0

    def _work(self) -> None:
        while True:
            with self._cond:
                while True:
                    if self._closed:
                        return
                    name, wait = self._next()
                    if name is not None:
                        break
                    self._cond.wait(wait)
                started = time.monotonic()
                self._busy[name] = started
            found, why = _usable_answer(name)
            with self._cond:
                self._busy.pop(name, None)
                if name not in self._refs:
                    self._again.discard(name)
                    continue  # no job lists it any more
                self._answer_started[name] = started
                if found:
                    self._addrs[name] = frozenset(found)
                    self._why.pop(name, None)
                else:  # no usable address: keep the addresses learned before, say what it answered
                    if why:
                        self._why[name] = why
                    else:
                        self._why.pop(name, None)
                if name in self._again:
                    self._again.discard(name)
                    self._schedule(name, 0.0)
                else:
                    self._schedule(name, time.monotonic() + (NAME_REFRESH_S if found else NAME_RETRY_S))
                self.generation += 1
                self._cond.notify_all()


def _in_nets(forms, nets) -> bool:
    return any(f.version == n.version and f in n for f in forms for n in nets)


def _no_host(forms) -> bool:
    return _in_nets(forms, _NO_HOST_NETS)


def _address(text):
    """An address (IPv6 in brackets or with a zone too), or None for anything else."""
    try:
        return ipaddress.ip_address(str(text).strip().strip("[]"))
    except ValueError:
        return None


def _forms(ip) -> tuple | None:
    """What an address reaches (``_reaches``), or None when ``ip`` is not an address literal (no brackets)."""
    try:
        return _reaches(ipaddress.ip_address(ip))
    except ValueError:
        return None


def _usable_answer(name: str) -> tuple[set, str | None]:
    """(every address the name's answer reaches when it has a usable one, loopback included, or empty; what it
    answered when nothing was usable)."""
    found: set = set()
    loopback: set = set()
    odd: list[str] = []  # the answers that are no remote host's address, as the resolver wrote them
    try:
        answer = resolve(name)  # the module's resolve (tests replace it)
    except Exception:  # noqa: BLE001 - a name that does not resolve stays unresolved and is retried
        return found, None
    for ip in answer:
        try:
            forms = _reaches(ipaddress.ip_address(ip))
        except ValueError:
            continue
        if _no_host(forms):
            odd.append(str(ip))
        elif _in_nets(forms, _LOOPBACK_NETS):
            odd.append(str(ip))
            loopback.update(forms)
        else:
            found.update(forms)
    if found:
        return found | loopback, None
    if not odd:
        return found, None
    shown = ", ".join(odd[:3]) + (" ..." if len(odd) > 3 else "")
    return found, f"answers only {shown}, a {'loopback or ' if loopback else ''}DNS sinkhole answer"


_RESOLVER: NameResolver | None = None
_RESOLVER_LOCK = threading.Lock()


def name_resolver() -> NameResolver:
    """The resolver of this node process (one for every job)."""
    global _RESOLVER
    with _RESOLVER_LOCK:
        if _RESOLVER is None:
            _RESOLVER = NameResolver()
        return _RESOLVER


class Unresolved(str):
    """What ``match_ip`` answers while listed host names have no known address: the address may be one of them.
    ``whys`` says, per name, what its lookup answered when that was no usable address (a sinkhole)."""

    names: tuple[str, ...] = ()

    def __new__(cls, names, whys: dict[str, str] | None = None) -> "Unresolved":
        names, whys = tuple(names), dict(whys or {})
        shown = ", ".join(f"{n} ({whys[n]})" if whys.get(n) else n for n in names[:3])
        shown += f" and {len(names) - 3} more" if len(names) > 3 else ""
        self = super().__new__(cls, f"never-scan host name{'s' if len(names) > 1 else ''} {shown}")
        self.names = names
        return self


class Tied(str):
    """What ``match_ip`` answers for an address tied to a never-scan host (#17): a name this job resolved (a target,
    registry or redirect host, a team SNI hostname) answered it together with a listed address (``address``, matched
    by ``entry``), or the name itself is listed (``address`` None).  One name is one host, so the whole host is left
    out wherever else the job meets that address (an IP target, a CIDR or a-b range, a range sweep)."""

    name: str = ""
    address: str | None = None
    entry: str | None = None

    def __new__(cls, name: str, address: str | None = None, entry: str | None = None) -> Self:
        if address is None:
            text = f"an address of {name}, which is on the never-scan list"
        else:
            text = f"an address of {name}, which also resolves to {address}, on the never-scan list"
            if entry and entry != address:
                text += f" ({entry})"
        self = super().__new__(cls, text)
        self.name, self.address, self.entry = name, address, entry
        return self


class NeverScan:
    """The never-scan list of one job.  ``match_ip`` / ``blocks_ip`` answer for an address, ``blocks_host`` for a name
    exactly as listed.  Host name entries also block every address they resolve to; the node-wide NameResolver looks
    them up, never the caller (a name that is loopback by definition is not looked up: it blocks the loopback
    addresses).  A name the job starts listing is looked up again for it, and the job's first check
    waits (at most NAME_LOOKUP_S) for that lookup.  While a listed name has no known address, every address is refused
    (``Unresolved``): ``unresolved`` lists those names, ``held_by`` the ones that held a target during this job."""

    def __init__(self, lines: list[str] | None = None, resolver: NameResolver | None = None) -> None:
        self._lock = threading.Lock()
        self._nets: list[tuple[ipaddress._BaseNetwork, str]] = []
        self._hosts: set[str] = set()  # listed host names the resolver looks up
        self._loopback_names: set[str] = set()  # listed names that are loopback by definition (never looked up)
        self._idna2003: set[str] = set()  # what IDNA 2003 software reads a listed ß/ς name as (matched, not looked up)
        self._resolver = resolver or name_resolver()
        self._listed: set[str] = set()  # names this list holds on the resolver (released when the list goes away)
        self._release = weakref.finalize(self, self._resolver.release, self._listed)
        self._closed = False
        self._name_addrs: dict[str, set] = {}  # listed name -> every address it resolved to during this job
        self._fresh_after: dict[str, float] = {}  # listed name -> when this job started listing it
        self._fresh: set[str] = set()  # listed names with an answer from a lookup made for this job (or after)
        self._why: dict[str, str] = {}  # listed name -> what it answered when that was no usable address
        self._hold_until: dict[str, float] = {}  # listed name -> until when a check waits for that lookup
        self._by_addr: dict = {}  # address -> the listed name it belongs to
        # #17: every name this job resolved -> its answers (in answer order), and the addresses tied to a never-scan
        # host through them (address -> Tied).  Kept for the whole job; the ties follow the list (update/_merge).
        self._learned: dict[str, tuple] = {}
        self._tied: dict = {}
        self._unresolved: tuple[str, ...] = ()
        self._entry: Unresolved | None = None  # what match_ip answers while there are unresolved names
        self._waiting: tuple[str, ...] = ()  # names still inside their hold without that lookup's answer
        self._hold_end = 0.0
        self._seen = -1  # resolver generation merged so far
        self.held_by: set[str] = set()
        # an address got as far as the listed names' check during this job: its held_by says whether they resolved
        # (the server ends or keeps a "held" badge only on such jobs; #298 review)
        self.names_checked = False
        self.update(lines or [])

    def update(self, lines: list[str]) -> None:
        """Set the list (a new list from a heartbeat replaces the old one), at once: no DNS here.  Host names new to
        this list are looked up again for it (the next check waits for that, bounded); the others soon."""
        nets: list[tuple[ipaddress._BaseNetwork, str]] = []
        hosts: set[str] = set()
        loopback_names: set[str] = set()
        for raw in lines or []:
            text = str(raw).strip()
            if not text:
                continue
            parsed = _parse_entry(text)
            if parsed is None:
                name = host_key(text)
                (loopback_names if is_loopback_name(name) else hosts).add(name)
            else:
                nets.extend((net, parsed[1]) for net in parsed[0])
        if loopback_names:  # its own answer, without a lookup: the loopback addresses (re-review 5879769432)
            label = f"an address of {min(loopback_names)}"
            nets.extend((net, label) for net in _LOOPBACK_NETS)
        with self._lock:
            added, removed = hosts - self._hosts, self._hosts - hosts
            self._nets, self._hosts, self._loopback_names = nets, hosts, loopback_names
            self._idna2003 = {other for other in map(idn.idna2003_form, hosts) if other}
            self._name_addrs = {n: a for n, a in self._name_addrs.items() if n in hosts}
            now = time.monotonic()
            for name in removed:
                for table in (self._fresh_after, self._hold_until, self._why):
                    table.pop(name, None)
                self._fresh.discard(name)
            for name in added:
                self._fresh_after[name] = now
                self._hold_until[name] = now + NAME_LOOKUP_S
            if not self._closed:  # a list the job's end already closed holds nothing on the resolver
                gone, new = removed & self._listed, added - self._listed
                self._listed.difference_update(gone)
                self._listed.update(new)
                self._resolver.release(gone)
                self._resolver.acquire(new)
                self._resolver.want_fresh(added, now)
                self._resolver.look_up_soon(hosts - added)  # a changed list: its other names are looked up again soon
            self._seen = -1
            self._index(ties=True)

    def close(self) -> None:
        """The job ended: give its names back to the resolver, once (a later update() touches the resolver no more)."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            names = set(self._listed)
            self._listed.clear()
        self._release.detach()
        self._resolver.release(names)

    def _merge(self, hold: bool) -> None:
        """Take the resolver's answers into this job's list.  ``hold``: first wait (bounded) for the lookups made for
        this job of the names it started listing less than NAME_LOOKUP_S ago, so the job's first target is checked
        against a current answer and a normal lookup costs no target."""
        if hold and self._waiting and time.monotonic() < self._hold_end:
            with self._lock:
                since = {n: self._fresh_after[n] for n in self._waiting if n in self._fresh_after}
            self._resolver.wait_fresh(since, self._hold_end)
        generation = self._resolver.generation
        if generation == self._seen:
            return
        with self._lock:
            hosts = list(self._hosts)
        answers = self._resolver.answers(hosts)
        with self._lock:
            for name, (addrs, started, why) in answers.items():
                if name not in self._hosts:
                    continue  # taken off the list meanwhile
                if addrs:  # answers add to what the name resolved to before: never narrower during a job
                    self._name_addrs.setdefault(name, set()).update(addrs)
                if started is not None and started >= self._fresh_after.get(name, 0.0) - FRESH_S:
                    self._fresh.add(name)
                if why:
                    self._why[name] = why
                else:
                    self._why.pop(name, None)
            self._seen = generation
            self._index()

    def _index(self, ties: bool = False) -> None:  # with the lock held
        by_addr = {addr: name for name, addrs in sorted(self._name_addrs.items()) for addr in addrs}
        ties = ties or by_addr != self._by_addr  # the ties change only with the entries or the listed names' answers
        self._by_addr = by_addr
        if ties:
            self._tied = {}
            for name, addrs in self._learned.items():
                self._add_ties(name, addrs)
        self._unresolved = tuple(sorted(n for n in self._hosts if not self._name_addrs.get(n)))
        self._entry = Unresolved(self._unresolved, {n: self._why[n] for n in self._unresolved if n in self._why}) \
            if self._unresolved else None
        now = time.monotonic()
        waiting = [n for n in self._hosts if n not in self._fresh and self._hold_until.get(n, 0.0) > now]
        self._waiting = tuple(waiting)
        self._hold_end = max((self._hold_until[n] for n in waiting), default=0.0)

    def sync(self) -> None:
        """Take in the resolver's latest answers without waiting (the job's watcher calls this every few seconds, so
        a job keeps every address a listed name answered while it ran, even between its own checks)."""
        self._merge(hold=False)

    @property
    def unresolved(self) -> list[str]:
        """Listed host names with no known address yet (every address is refused while there is one)."""
        self._merge(hold=False)
        return list(self._unresolved)

    def match_ip(self, ip: str) -> str | None:
        """Why ``ip`` must not be scanned: the matching entry (an address, CIDR or range; "an address of <name>" for
        a listed host name; UNSPECIFIED for 0.0.0.0/8 and ::; ``Tied`` for an address of a host this job knows is
        never-scan by another of its addresses or its name; ``Unresolved`` while a listed host name has no known
        address, since ``ip`` may be that host), or None when it may be scanned.  Anything that is not an IP address
        is refused.  May wait up to NAME_LOOKUP_S for the lookups of newly listed names (job threads only)."""
        forms = _forms(ip)
        if forms is None:
            return "not an IP address"
        if _in_nets(forms, _UNSPECIFIED_NETS):
            return UNSPECIFIED
        self._merge(hold=True)
        with self._lock:
            label = self._direct(forms)
            if label is not None:
                return label
            for f in forms:
                tie = self._tied.get(f)
                if tie is not None:
                    return tie
            self.names_checked = True
            if self._entry is not None:
                self.held_by.update(self._unresolved)
                return self._entry
        return None

    def listed_ip(self, ip: str) -> str | None:
        """``match_ip`` without the ties and the unresolved names (no side effects): the entry that lists ``ip``
        itself, UNSPECIFIED, or None."""
        forms = _forms(ip)
        if forms is None:
            return "not an IP address"
        if _in_nets(forms, _UNSPECIFIED_NETS):
            return UNSPECIFIED
        self._merge(hold=True)
        with self._lock:
            return self._direct(forms)

    def learn(self, name: str, addresses: Iterable[str]) -> None:
        """Record that ``name`` resolved to ``addresses`` during this job (#17).  If the name is listed, or any of
        those addresses is (now or after a later update of the list), every one of them is tied to it: refused by
        ``match_ip`` for the rest of the job, wherever it appears.  No DNS here."""
        key = host_key(name)
        got = [f for f in (_address(a) for a in addresses or ()) if f is not None]
        if not key or not got:
            return
        with self._lock:
            old = self._learned.get(key, ())
            merged = tuple(dict.fromkeys(old + tuple(got)))  # answers add up during a job, never narrower
            if merged == old:
                return
            self._learned[key] = merged
            self._add_ties(key, merged)

    def _direct(self, forms) -> str | None:  # with the lock held
        for f in forms:
            for net, label in self._nets:
                if f.version == net.version and f in net:
                    return label
            name = self._by_addr.get(f)
            if name is not None:
                return f"an address of {name}"
        return None

    def _listed_name(self, name: str) -> bool:  # with the lock held; ``name`` is a host_key
        listed = self._hosts | self._loopback_names
        return name in listed or name in self._idna2003 or idn.idna2003_form(name) in listed

    def _add_ties(self, name: str, addrs: tuple) -> None:  # with the lock held
        tie = None
        if self._listed_name(name):
            tie = Tied(name)
        else:
            for addr in addrs:
                label = self._direct(_reaches(addr))
                if label is not None:
                    tie = Tied(name, ip_text(addr), label)
                    break
        if tie is None:
            return
        for addr in addrs:
            for f in _reaches(addr):
                self._tied.setdefault(f, tie)

    def held_names(self) -> list[str]:
        """Listed host names that held a target during this job (they had no known address when it was checked)."""
        with self._lock:
            return sorted(self.held_by)

    def blocks_ip(self, ip: str) -> bool:
        return self.match_ip(ip) is not None

    def blocks_host(self, name: str) -> bool:
        """Whether the name itself is listed, compared as A-labels (CB-09).  A name with ``ß`` or ``ς`` and the
        different name IDNA 2003 software reads it as (``xn--fa-hia.lab`` / ``fass.lab``) keep each other out: fail
        closed.  Only the listed form is looked up for its addresses (the other one usually does not exist, and an
        unresolved listed name holds every target)."""
        name = host_key(name)
        with self._lock:
            return self._listed_name(name)


@dataclass
class Target:
    label: str  # what the customer wrote (IP or hostname)
    ip: str | None  # checked address to connect to (None = could not resolve)
    error: str | None = None
    addresses: tuple[str, ...] = ()  # a hostname: every address it resolved to (all checked); an IP: empty


def resolve(name: str, timeout: float = 5.0) -> list[str]:
    """Resolve a hostname to unique addresses (IPv4 first).  Raises OSError on failure.  ``timeout`` is kept for
    callers: getaddrinfo uses the system resolver's own timeout (socket.setdefaulttimeout does not apply to it, and
    setting that process-wide default here changed the timeout of sockets other threads created meanwhile)."""
    infos = socket.getaddrinfo(a_label(name), None, proto=socket.IPPROTO_TCP)
    out: list[str] = []
    for family, *_rest, sockaddr in infos:
        try:
            ip = ip_text(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            ip = sockaddr[0]
        if ip not in out:
            out.append(ip)
    out.sort(key=lambda a: (":" in a, a))
    return out


# ----------------------------------------------------------------------------- the network gate
# Every connection a collector makes to a customer target goes through one of these, so the never-scan list is applied
# to the exact address that is connected to, at the moment of connecting (it can change while a job runs):
#   resolve_checked(host, never)        resolve once; refuse the name if it or ANY of its addresses is never-scan
#   checked_ip(ip, never)               re-check an address just before a driver (psycopg, paramiko ...) connects to it
#   checked_target(target, never)       re-check an expanded target: a name by every address it resolved to
#   connect(ip, port, never, timeout)   check + open the TCP socket to that address
#   udp_connect(ip, port, never, ...)   check + a connected UDP socket to that address (IKE)
#   http_client(url, ip, never, ...)    an httpx client pinned to the checked address (Host/SNI/certificate name kept)
#   requests_adapter(host, ip, never)   the same for a requests session (pywinrm): no second lookup, no proxy
# tests/test_network_gate.py fails when a collector module opens sockets or HTTP clients any other way.


class Blocked(Exception):
    """The target (name or address) is on the never-scan list, or ``what`` is a name and ``address``, one of the
    addresses it resolves to, is.  ``entry`` is the list entry that matched (NeverScan.match_ip)."""

    status = "skipped_never_scan"
    address: str | None = None
    entry: str | None = None

    def __init__(self, what: str, address: str | None = None, entry: str | None = None) -> None:
        if isinstance(entry, Unresolved):
            subject = f"{what} ({address})" if address else what
            many = len(entry.names) > 1
            text = (f"{subject} was not scanned: the {entry} {'have' if many else 'has'} not resolved from the scan "
                    f"node, so the node cannot tell which addresses are {'those hosts' if many else 'that host'}")
        elif isinstance(entry, Tied):
            text = f"{what} resolves to {address}, {entry}" if address else f"{what} is {entry}"
        elif entry == UNSPECIFIED:
            reaches = ()
            try:
                reaches = _reaches(ipaddress.ip_address(str(address or what).strip("[]")))
            except ValueError:
                pass
            form = f"an IPv6 form of {reaches[1]}, " if len(reaches) > 1 else ""  # IPv4-mapped or NAT64
            head = f"{what} resolves to {address}," if address else f"{what} is"
            text = f"{head} {form}in 0.0.0.0/8 or ::, which reaches the scan node itself, so it is never scanned"
        else:
            head = f"{what} resolves to {address}, which is" if address else f"{what} is"
            text = f"{head} on the never-scan list" + (f" ({entry})" if entry and entry not in (what, address) else "")
        super().__init__(text)
        self.what, self.address, self.entry = what, address, entry


def is_ip(text) -> bool:
    """Whether ``text`` is an IP address literal (IPv4, or IPv6 with or without a zone; no brackets)."""
    try:
        ipaddress.ip_address(str(text))
        return True
    except ValueError:
        return False


def host_port(host: str, port: int | str) -> str:
    """``host:port`` for an asset location, with an IPv6 address in brackets (``[fd00::5]:5696``) so the port can be
    read back; a host already in brackets, an IPv4 address or a name is used as is."""
    text = str(host)
    if ":" in text and not text.startswith("["):
        text = f"[{text}]"
    return f"{text}:{port}"


def checked_ip(ip: str, never: NeverScan) -> str:
    """The address itself, after checking it against the current never-scan list (raises Blocked)."""
    entry = never.match_ip(ip)
    if entry is not None:
        raise Blocked(ip, entry=entry)
    return ip


def _check_name(name: str, addresses, never: NeverScan) -> None:
    """Raise Blocked if the name or ANY of its addresses is on the never-scan list.  An address listed itself is named
    first; then one tied to another never-scan name of this job (Tied), or held by an unresolved listed name."""
    if never.blocks_host(name):
        raise Blocked(name)
    for ip in addresses:
        entry = never.listed_ip(ip)
        if entry is not None:
            raise Blocked(name, ip, entry)
    for ip in addresses:
        entry = never.match_ip(ip)
        if entry is not None:
            raise Blocked(name, ip, entry)


def _look_up(name: str, never: NeverScan, timeout: float = 5.0) -> list[str]:
    """Resolve a host name (an A-label) once, unless it is listed itself (Blocked, no lookup), and record its answer
    on the job's list (NeverScan.learn), so its other addresses are known to be that host.  Raises Blocked or
    OSError."""
    _check_name(name, (), never)  # a listed name is not looked up
    addresses = resolve(name, timeout)
    if not addresses:
        raise socket.gaierror(socket.EAI_NONAME, f"{name} has no address")
    never.learn(name, addresses)
    return addresses


def resolve_checked(host: str, never: NeverScan, timeout: float = 5.0) -> list[str]:
    """Resolve once and apply never-scan to the whole name: if the name or ANY address it resolves to is on the list,
    the name is refused, so a dual-stack host listed by one address is not scanned over the other, and a client that
    resolves the name again itself (WinRM, a driver) cannot reach a listed address either.  Returns every address
    (IPv4 first); connect only to one of them.  An IP literal is checked as itself (and refused when a name this job
    resolved ties it to a never-scan host: NeverScan.learn).
    Raises Blocked, or OSError when the name does not resolve (or resolves to no address)."""
    text = str(host or "").strip().strip("[]")
    if is_ip(text):
        return [checked_ip(text, never)]
    name = a_label(text)  # raises BadName (an OSError) for a name IDNA 2008 refuses
    addresses = _look_up(name, never, timeout)
    _check_name(name, addresses, never)
    return addresses


def checked_target(target: Target, never: NeverScan) -> str:
    """Re-check an expanded target just before connecting (the list can change while a job runs): an address by
    itself, a name by its own entry and by EVERY address it resolved to.  Returns the address to connect to (it is
    checked again at connect time).  Raises Blocked."""
    if target.ip is None:
        raise ValueError(f"{target.label} has no address to connect to")
    if target.addresses:
        _check_name(target.label, target.addresses, never)
    return checked_ip(target.ip, never)


def connect(ip: str, port: int, never: NeverScan, timeout: float) -> socket.socket:
    """TCP connection to a checked address.  Raises Blocked or OSError (socket.timeout, ConnectionRefusedError ...)."""
    checked_ip(ip, never)
    return socket.create_connection((ip, int(port)), timeout=timeout)


def udp_connect(ip: str, port: int, never: NeverScan, timeout: float) -> socket.socket:
    """A connected UDP socket to a checked address (IKE).  Connected, so only that address's datagrams are read and
    an ICMP port-unreachable shows up as ConnectionRefusedError.  Raises Blocked or OSError."""
    checked_ip(ip, never)
    sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.connect((ip, int(port)))
    except BaseException:
        sock.close()
        raise
    return sock


def http_client(url: str, ip: str, never: NeverScan, **kwargs):
    """An httpx.Client for ``url`` that connects only to ``ip`` (checked here and again before every request, so a
    never-scan change applies to a client that is already open: Blocked), while the Host header, TLS SNI and
    certificate name check still use the URL's host name.  So the HTTP client never resolves the name again: DNS
    cannot move it to an address that was not checked.  kwargs go to httpx.Client (verify, headers, timeout ...);
    redirects are never followed and the environment's proxies are not used."""
    import httpx

    checked_ip(ip, never)
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    default_port = port == (443 if parts.scheme == "https" else 80)
    literal = f"[{ip}]" if ":" in ip else ip
    pinned = f"{parts.scheme}://{literal}:{port}{parts.path or ''}"
    host_header = (f"[{host}]" if ":" in host else host) + ("" if default_port else f":{port}")
    sni = None if is_ip(host) else host

    class _Pinned(httpx.HTTPTransport):
        def handle_request(self, request):
            checked_ip(ip, never)  # raises Blocked out of client.get / send / stream
            if sni:
                request.extensions = {**request.extensions, "sni_hostname": sni}
            return super().handle_request(request)

    verify = kwargs.pop("verify", True)
    headers = {**(kwargs.pop("headers", None) or {}), "Host": host_header}
    kwargs.pop("follow_redirects", None)
    kwargs.pop("trust_env", None)
    return httpx.Client(base_url=pinned, headers=headers, transport=_Pinned(verify=verify), follow_redirects=False,
                        trust_env=False, **kwargs)


def requests_adapter(host: str, ip: str, never: NeverScan):
    """A ``requests`` HTTPAdapter for a client that connects by name (pywinrm): every request to ``host`` connects to
    ``ip`` only (checked here and again before each request, so the list applies live), while the Host header, TLS SNI
    and the certificate name check keep ``host``.  The name is never resolved again, no proxy is used (not even one
    from the environment), and a request for any other host is refused."""
    import requests
    from requests.adapters import HTTPAdapter

    if not hasattr(HTTPAdapter, "get_connection_with_tls_context"):  # requests < 2.32.2 would bypass the pin
        raise RuntimeError("requests is too old to pin connections (2.32.2 or later is needed)")
    checked_ip(ip, never)
    want = str(host).strip("[]").lower().rstrip(".")
    by_name = not is_ip(want)

    class _Pinned(HTTPAdapter):
        zs_pinned_to = (want, ip)  # what this adapter connects (for callers that must check a session is pinned)

        def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
            host_params, pool_kwargs = self.build_connection_pool_key_attributes(request, verify, cert)
            got = str(host_params.get("host") or "").strip("[]").lower().rstrip(".")
            if got != want:
                raise requests.exceptions.ConnectionError(f"{got or 'a request'} is not {want}, the host that was "
                                                          "checked; refused", request=request)
            checked_ip(ip, never)
            if by_name:
                pool_kwargs = {**pool_kwargs, "server_hostname": want, "assert_hostname": want}
            return self.poolmanager.connection_from_host(**{**host_params, "host": ip}, pool_kwargs=pool_kwargs)

        def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
            netloc = urlsplit(request.url).netloc.rsplit("@", 1)[-1]
            request.headers["Host"] = netloc  # the pool's host is the address; the server sees the name
            return super().send(request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=None)

    return _Pinned()


# Network and broadcast addresses (N3, 14 Nov 2026; review of #250): an IPv4 CIDR line of /30 or larger leaves out its
# network or broadcast address only where that address is an OUTER EDGE of the contiguous block the configured lines
# form together (the network the customer entered).  A /23 split into two /24s keeps x.x.0.255 and x.x.1.0, a /24
# split into two /25s keeps .127 and .128, and a real /29 on its own still skips its network and broadcast.  An address
# written out (alone or in an a-b range) is always scanned; IPv6 is always scanned whole.  A network range's job says
# which of its addresses to skip (``skip_addresses``, computed by ZeroShield over every range of the team, which this
# node cannot see); a server source's target list is applied here as one block (``boundary_skips``).  Same rule as
# the backend's counts (targets.boundary_skips).


def _v4_interval(line: str) -> tuple[int, int, bool] | None:
    """(first, last, is_cidr) of an IPv4 address, CIDR or a-b line, or None."""
    text = line.strip()
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            return (int(net.network_address), int(net.broadcast_address), True) if net.version == 4 else None
        if "-" in text:
            left, right = (x.strip() for x in text.split("-", 1))
            a, b = ipaddress.ip_address(left), ipaddress.ip_address(right)
            return (int(a), int(b), False) if a.version == b.version == 4 and int(b) >= int(a) else None
        addr = ipaddress.ip_address(text)
        return (int(addr), int(addr), False) if addr.version == 4 else None
    except ValueError:
        return None


def boundary_skips(lines: list[str]) -> set[str]:
    """IPv4 addresses (text) left out of ``lines`` as network/broadcast addresses (rule above)."""
    every, nets, written = [], [], []
    for line in lines:
        iv = _v4_interval(str(line))
        if iv is None:
            continue
        every.append(iv[:2])
        if iv[2]:
            if iv[1] - iv[0] + 1 >= 4:  # a /31 and a /32 have no network or broadcast address
                nets.append(iv[:2])
        else:
            written.append(iv[:2])
    blocks: list[list[int]] = []
    for first, last in sorted(every):
        if blocks and first <= blocks[-1][1] + 1:
            blocks[-1][1] = max(blocks[-1][1], last)
        else:
            blocks.append([first, last])
    starts, ends = {b[0] for b in blocks}, {b[1] for b in blocks}
    skip = {f for f, _l in nets if f in starts} | {l for _f, l in nets if l in ends}
    return {str(ipaddress.IPv4Address(a)) for a in skip if not any(w[0] <= a <= w[1] for w in written)}


def iter_line_ips(line: str, skip: set[str] | frozenset[str] | None = None) -> Iterator[str] | None:
    """Addresses of an IP / CIDR / range line, or None if the line is a hostname.  ``skip``: the addresses a CIDR line
    leaves out as network/broadcast (``boundary_skips`` of the lines it was configured with); None: the line alone."""
    text = line.strip()
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            if net.num_addresses == 1:
                return iter([ip_text(net.network_address)])
            if net.version != 4:
                return (ip_text(a) for a in net)
            left_out = boundary_skips([text]) if skip is None else skip
            return (t for t in (ip_text(a) for a in net) if t not in left_out)
        if "-" in text:
            left, right = text.split("-", 1)
            try:
                a, b = ipaddress.ip_address(left.strip()), ipaddress.ip_address(right.strip())
            except ValueError:
                a = b = None
            if a is not None and b is not None and a.version == b.version and int(b) >= int(a):
                return (ip_text(ipaddress.IPv4Address(i) if a.version == 4 else ipaddress.IPv6Address(i))
                        for i in range(int(a), int(b) + 1))
        return iter([ip_text(ipaddress.ip_address(text))])
    except ValueError:
        return None


def expand_targets(lines: list[str], never: NeverScan, limit: int = MAX_EXPANDED,
                   reasons: dict[str, str] | None = None) -> tuple[list[Target], list[str]]:
    """(targets to scan, labels skipped by never-scan).  Duplicate IPs are scanned once.  A hostname is skipped when
    it or any address it resolves to is on the list; IP, CIDR and range lines are checked address by address.
    ``reasons``, when given, receives why each label was skipped (the address and the entry that matched)."""
    seen: set[str] = set()
    targets: list[Target] = []
    skipped: list[str] = []
    edges = boundary_skips(lines)  # the list is one configuration: network/broadcast only at its outer edges (N3)
    # #17: every name is resolved before any target is checked, so an address of a never-scan host that one name
    # reveals is left out of every range and IP line, and out of the host's other names, whatever the line order
    looked: dict[int, tuple[str, list[str] | Exception]] = {}
    for i, line in enumerate(lines):
        if iter_line_ips(line, edges) is not None:
            continue
        try:
            name = a_label(line)
        except BadName as exc:
            looked[i] = (line.strip(), exc)
            continue
        try:
            looked[i] = (name, _look_up(name, never))
        except (Blocked, OSError) as exc:
            looked[i] = (name, exc)
    for i, line in enumerate(lines):
        if i in looked:
            name, got = looked[i]
            if isinstance(got, BadName):
                targets.append(Target(name, None, got.strerror))
                continue
            if isinstance(got, list):
                try:
                    _check_name(name, got, never)
                except Blocked as exc:
                    got = exc
            if isinstance(got, Blocked):
                skipped.append(name)
                if reasons is not None:
                    reasons[name] = str(got)
                continue
            if isinstance(got, OSError):
                targets.append(Target(name, None, f"could not resolve {name}: {got.__class__.__name__}"))
                continue
            addrs = got
            ip = addrs[0]
            if ip in seen:
                continue
            seen.add(ip)
            targets.append(Target(name, ip, addresses=tuple(addrs)))
            continue
        for ip in iter_line_ips(line, edges) or ():
            if len(seen) >= limit:
                break
            if ip in seen:
                continue
            seen.add(ip)
            entry = never.match_ip(ip)
            if entry is not None:
                skipped.append(ip)
                if reasons is not None:
                    reasons[ip] = str(Blocked(ip, entry=entry))
                continue
            targets.append(Target(ip, ip))
    return targets, skipped


class RateLimiter:
    """Global connections-per-second cap plus a per-address concurrency cap.

    N8 (14 Nov 2026): the old token bucket held ``rate`` tokens, so a full bucket plus a second's refill let up to twice
    the rate start within one second (30 measured at 20/s).  Now connections are spaced ``1/rate`` apart (no burst),
    and the start times of the last ``floor(rate)`` connections are kept: a connection may start only once the oldest
    of them is a full second old, so no one-second window ever holds more than the configured rate."""

    def __init__(self, per_second: float = 20, per_server: int = 2) -> None:
        self.lock = threading.Lock()
        self._starts: collections.deque[float] = collections.deque()
        self._next = 0.0  # monotonic time of the next free slot
        self._set_rate(per_second)
        self.per_server = max(int(per_server or 1), 1)
        # weak: a semaphore lives only while a connection holds it, so a /16 sweep does not grow this forever
        self._sems: weakref.WeakValueDictionary[str, threading.BoundedSemaphore] = weakref.WeakValueDictionary()
        self._sem_lock = threading.Lock()
        self.connections = 0

    def _set_rate(self, per_second: float) -> None:  # with the lock held (or from __init__)
        self.rate = max(float(per_second or 1), 0.1)
        self.interval = 1.0 / self.rate
        self.window_cap = max(1, int(self.rate))  # starts allowed in any one second

    def configure(self, per_second: float, per_server: int) -> None:
        with self.lock:
            self._set_rate(per_second)
        with self._sem_lock:
            self.per_server = max(int(per_server or 1), 1)

    def _wait(self, now: float) -> float:
        """Seconds until a connection may start (0: now).  With the lock held."""
        while self._starts and now - self._starts[0] >= 1.0:
            self._starts.popleft()
        wait = max(self._next - now, 0.0)
        if len(self._starts) >= self.window_cap:
            wait = max(wait, self._starts[len(self._starts) - self.window_cap] + 1.0 - now)
        return wait

    def acquire(self, stop: threading.Event | None = None, deadline: float | None = None) -> bool:
        while True:
            with self.lock:
                now = time.monotonic()
                wait = self._wait(now)
                if wait <= 0:
                    self._starts.append(now)
                    # at most one slot is saved up (a late wake-up catches up once), never a burst
                    self._next = max(self._next, now - self.interval) + self.interval
                    self.connections += 1
                    return True
            if stop is not None and stop.is_set():
                return False
            if deadline is not None and time.monotonic() + wait > deadline:
                return False
            time.sleep(min(wait, 0.5))

    def server(self, ip: str) -> threading.BoundedSemaphore:
        with self._sem_lock:
            sem = self._sems.get(ip)
            if sem is None:
                sem = self._sems[ip] = threading.BoundedSemaphore(self.per_server)
            return sem


_NODE_LIMITER: RateLimiter | None = None
_NODE_LIMITER_LOCK = threading.Lock()


def node_limiter(per_second: float, per_server: int) -> RateLimiter:
    """The one limiter of this node process.  The agreed connections per second bind the node as a whole, however
    many network jobs it runs at once; the newest job's limits (the team's current settings) apply to all of them."""
    global _NODE_LIMITER
    with _NODE_LIMITER_LOCK:
        if _NODE_LIMITER is None:
            _NODE_LIMITER = RateLimiter(per_second, per_server)
        else:
            _NODE_LIMITER.configure(per_second, per_server)
        return _NODE_LIMITER


def shared_limiter() -> RateLimiter:
    """The node's one limiter for collectors whose jobs carry no rate limits (databases): the rate the newest network
    job set (the team's agreed connections per second), or the defaults until one ran.  It never changes the limits."""
    global _NODE_LIMITER
    with _NODE_LIMITER_LOCK:
        if _NODE_LIMITER is None:
            _NODE_LIMITER = RateLimiter()
        return _NODE_LIMITER


def local_ips() -> list[str]:
    out: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = info[4][0]
            if ip not in out and not ip.startswith("127.") and ip != "::1":
                out.append(ip)
    except OSError:
        pass
    try:  # the address used for the default route
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            ip = s.getsockname()[0]
            if ip not in out:
                out.insert(0, ip)
    except OSError:
        pass
    return out[:32]


def has_ipv6() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2001:db8::1", 9))
        return True
    except OSError:
        return False


import re as _re

_PRIVATE_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_DOCKER_BRIDGE = ipaddress.ip_network("172.17.0.0/16")
_IPV4_RE = _re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _private_v4_24(ip_str: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return None
    if not isinstance(addr, ipaddress.IPv4Address):
        return None
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return None
    if addr in _DOCKER_BRIDGE:
        return None
    if not any(addr in net for net in _PRIVATE_V4):
        return None
    return str(ipaddress.ip_network(f"{addr}/24", strict=False))


def _subnets_from_text(text: str, out: set[str]) -> None:
    for m in _IPV4_RE.finditer(text):
        ip_str = m.group(1)
        # Skip broadcast (.255) and subnet-mask/network (.0) entries from `route print` / `arp -a`
        if ip_str.endswith(".255") or ip_str.endswith(".0"):
            continue
        cidr = _private_v4_24(ip_str)
        if cidr:
            out.add(cidr)


def local_subnets(max_subnets: int = 32) -> list[str]:
    """Read-only auto-detection of reachable private RFC1918 /24 subnets from this host's interfaces, ARP/neighbor
    cache, routing table, and internal DNS resolvers (Windows + Linux). Never raises; excludes public, loopback,
    link-local, multicast, and default Docker bridge subnets."""
    import os
    import subprocess

    found: set[str] = set()
    for ip in local_ips():
        cidr = _private_v4_24(ip)
        if cidr:
            found.add(cidr)

    if os.name == "nt":
        for cmd in (["arp", "-a"], ["ipconfig", "/all"], ["route", "print", "-4"]):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
                if proc.stdout:
                    _subnets_from_text(proc.stdout, found)
            except Exception:
                pass
    else:
        for path in ("/proc/net/arp", "/etc/resolv.conf"):
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    _subnets_from_text(fh.read(65536), found)
            except OSError:
                pass
        try:
            with open("/proc/net/route", encoding="utf-8", errors="ignore") as fh:
                for line in fh.read(65536).splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 8:
                        continue
                    dest_hex, mask_hex = parts[1], parts[7]
                    if dest_hex == "00000000":
                        continue
                    try:
                        dest_ip = ipaddress.IPv4Address(int(dest_hex, 16).to_bytes(4, "little"))
                        mask_int = int.from_bytes(int(mask_hex, 16).to_bytes(4, "little"), "big")
                        prefix = bin(mask_int).count("1")
                    except ValueError:
                        continue
                    if prefix >= 20:
                        cidr = _private_v4_24(str(dest_ip))
                        if cidr:
                            found.add(cidr)
        except OSError:
            pass

    return sorted(found)[:max_subnets]
