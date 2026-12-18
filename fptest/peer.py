"""The suite's end of an open connection.

A Peer receives the testee's DATA and ACKs it the way SPEC.org sections 3.2 and 6 describe, and
it sends DATA of its own. Cases bend its behavior through two hooks to play a bad link.
"""

import heapq
import time
from dataclasses import dataclass

from . import wire
from .harness import Fail


@dataclass
class Ack:
    """An ACK the testee sent."""
    cum: int
    limit: int
    txn: int
    ack_delay: int
    nbits: int
    bitmap: bytes
    at: float
    pkt: wire.Packet

    def has(self, seq):
        """True if the ACK covers seq, through cum or through the bitmap."""
        if seq < self.cum:
            return True
        bit = seq - self.cum - 1
        return 0 <= bit < self.nbits and bool(self.bitmap[bit // 8] & (0x80 >> (bit % 8)))

    def __str__(self):
        return f"cum={self.cum} txn={self.txn}"


class Peer:
    def __init__(self, t, endpoint, conn_id, window=1024):
        self.t = t
        self.endpoint = endpoint
        self.conn_id = conn_id
        self.window = window

        # What the testee sent.
        self.data = []       # every DATA packet, in arrival order, including ones we "lost"
        self.held = {}       # seq -> payload of the packets we kept
        self.kept_at = {}    # seq -> arrival time of the first copy we kept
        self.above = set()   # the seqs we hold above cum
        self.cum = 0         # first seq still missing
        self.fin_seq = None
        self.top_txn = None  # highest txn among the packets we kept
        self.top_txn_at = 0.0
        self.acks = []       # every ACK from the testee, in arrival order
        self.acked = 0       # highest cum the testee has reported
        self.their_limit = 1024  # highest limit the testee has announced
        self.others = []     # packets that are neither DATA nor ACK
        self.packets = []    # every packet from the testee, in arrival order, whatever its conn_id
        self.arrivals = []   # arrival time of every packet from the testee
        self.answer_probes = False  # True, or a function that says yes or no to a probe size
        self.confirmed = []  # (time, size) of the probes we answered
        self.problems = []   # things the testee did that are wrong no matter the case

        # Hooks for playing a bad link.
        self.accept = lambda pkt: True   # False: the packet counts as lost. None: the hook took it.
        self.on_kept = self.send_ack     # what to do after keeping a packet; None for nothing

        self.next_txn = 0    # for the DATA we send

        # The path between the suite and the testee.
        self.delay = 0.0     # seconds every packet of ours spends on the way to the testee
        self.limit = None    # the limit our ACKs announce; None means cum + window
        self.in_transit = [] # heap of (arrival time, order, packet or callable)
        self.order = 0

    # --- receiving -----------------------------------------------------------

    def handle(self, pkt):
        self.packets.append(pkt)
        if pkt.version != wire.VERSION or pkt.conn_id != self.conn_id:
            self.problems.append(f"the testee sent a {pkt.type_name} with version {pkt.version} "
                                 f"and conn_id {pkt.conn_id:08x} on connection {self.conn_id:08x}")
            return
        self.arrivals.append(pkt.at)
        if pkt.type == wire.DATA:
            self.data.append(pkt)
            verdict = self.accept(pkt)
            if not verdict:
                if verdict is False:
                    self.t.log(f"the suite treats seq={pkt.seq} txn={pkt.txn} as lost")
                return
            self.keep(pkt)
            if self.on_kept:
                self.on_kept()
        elif pkt.type == wire.ACK:
            fields = pkt.ack_fields()
            if fields is None:
                self.problems.append(f"the testee sent a malformed ACK ({len(pkt.payload)}-byte body)")
                return
            cum, limit, txn, ack_delay, nbits, _, bitmap = fields
            self.acks.append(Ack(cum, limit, txn, ack_delay, nbits, bitmap, pkt.at, pkt))
            self.acked = max(self.acked, cum)
            self.their_limit = max(self.their_limit, limit)
        else:
            self.others.append(pkt)
            if pkt.type == wire.PROBE and self.answer_probes:
                size = len(pkt.payload)
                if self.answer_probes is True or self.answer_probes(size):
                    self.confirmed.append((pkt.at, size))
                    self.transmit(wire.header(wire.PROBE_ACK, self.conn_id, seq=size))

    def keep(self, pkt):
        if len(pkt.payload) > wire.MAX_PAYLOAD:
            self.problems.append(f"DATA seq={pkt.seq} carries {len(pkt.payload)} bytes, the maximum is {wire.MAX_PAYLOAD}")
        earlier = self.held.get(pkt.seq)
        if earlier is not None and earlier != pkt.payload:
            self.problems.append(f"seq={pkt.seq} was resent with a different payload "
                                 f"({len(earlier)} bytes the first time, {len(pkt.payload)} bytes in txn={pkt.txn})")
        self.held.setdefault(pkt.seq, pkt.payload)
        self.kept_at.setdefault(pkt.seq, pkt.at)
        if pkt.seq >= self.cum:
            self.above.add(pkt.seq)
        if pkt.flags & wire.FLAG_LIMITED and self.window < 131072:
            self.window *= 2  # the sender says our limit holds it back, see SPEC.org section 8
        if pkt.flags & wire.FLAG_FIN:
            if self.fin_seq is not None and self.fin_seq != pkt.seq:
                self.problems.append(f"FIN on seq={pkt.seq}, but seq={self.fin_seq} already had it")
            self.fin_seq = pkt.seq
        if self.top_txn is None or pkt.txn > self.top_txn:
            self.top_txn = pkt.txn
            self.top_txn_at = pkt.at
        while self.cum in self.held:
            self.above.discard(self.cum)
            self.cum += 1

    def ack_bytes(self):
        delay = int((time.monotonic() - self.top_txn_at) * 1e6) if self.top_txn is not None else 0
        limit = self.cum + self.window if self.limit is None else self.limit
        return wire.ack(self.conn_id, self.cum, limit, self.top_txn or 0, delay, self.above)

    def send_ack(self):
        self.transmit(self.ack_bytes())

    def transmit(self, raw):
        """Send a packet, after `delay` seconds on the path if there is one."""
        if not self.delay:
            self.endpoint.send(raw)
            return
        self.order += 1
        heapq.heappush(self.in_transit, (time.monotonic() + self.delay, self.order, raw))

    def schedule(self, at, action):
        """Run `action` from pump() once the clock reaches `at`."""
        self.order += 1
        heapq.heappush(self.in_transit, (at, self.order, action))

    def release_arrived(self):
        """Hand over the packets whose time on the path is up. Returns when the next one is due."""
        while self.in_transit and self.in_transit[0][0] <= time.monotonic():
            item = heapq.heappop(self.in_transit)[2]
            if callable(item):
                item()
            else:
                self.endpoint.send(item)
        return self.in_transit[0][0] - time.monotonic() if self.in_transit else 0.05

    def pump(self, duration, until=None):
        """Process what arrives for `duration` seconds, or until `until()` is true."""
        deadline = time.monotonic() + duration
        while True:
            if until and until():
                return True
            next_due = self.release_arrived()
            got = self.endpoint.recv(min(deadline - time.monotonic(), next_due, 0.05))
            if got is None:
                if time.monotonic() >= deadline:
                    return bool(until and until())
                continue
            pkt = wire.parse(got[0])
            if pkt is None:
                self.problems.append(f"the testee sent a {len(got[0])}-byte datagram, too short for a header")
                continue
            pkt.at = time.monotonic()
            pkt.addr = got[1]
            self.handle(pkt)

    def stream_done(self):
        return self.fin_seq is not None and self.cum > self.fin_seq

    def stream(self):
        """The bytes received in order so far."""
        return b"".join(self.held[seq] for seq in range(self.cum))

    def progress(self):
        fin = f"FIN on seq={self.fin_seq}" if self.fin_seq is not None else "no FIN yet"
        return f"{self.cum} packet{'s' if self.cum != 1 else ''} in order, {fin}"

    def wait_data(self, what, timeout, match=lambda pkt: True):
        """The next DATA packet that matches, counting from now."""
        start = len(self.data)
        found = []

        def arrived():
            found[:] = [pkt for pkt in self.data[start:] if match(pkt)]
            return bool(found)

        if self.pump(timeout, arrived):
            return found[0]
        self.t.check_alive()
        raise Fail(f"no {what} within {timeout * 1000:.0f} ms")

    # --- sending -------------------------------------------------------------

    def send_data(self, seq, payload=b"", flags=0, txn=None, conn_id=None):
        """Send one DATA packet. Each call uses the next txn unless one is given."""
        if txn is None:
            txn = self.next_txn
            self.next_txn += 1
        self.transmit(wire.data(self.conn_id if conn_id is None else conn_id, seq, txn, payload, flags))
        return time.monotonic()

    def wait_ack(self, what, timeout, match):
        """The next ACK that matches, counting from now."""
        start = len(self.acks)
        found = []

        def arrived():
            found[:] = [ack for ack in self.acks[start:] if match(ack)]
            return bool(found)

        if self.pump(timeout, arrived):
            return found[0]
        self.t.check_alive()
        seen = ", ".join(str(ack) for ack in self.acks[start:][-4:])
        raise Fail(f"no {what} within {timeout * 1000:.0f} ms"
                   + (f", only ACKs with {seen}" if seen else ", and no ACK at all"))

    def check_problems(self):
        if self.problems:
            raise Fail(self.problems[0])
