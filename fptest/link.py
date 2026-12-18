"""A bottleneck link between the testee and the suite's receiver.

DATA packets from the testee pass through a queue that drains at a fixed rate. A packet that
would have to wait longer than the buffer allows is dropped, like at the tail of a router queue.
What comes out of the queue reaches the receiver, and the ACK takes `delay` seconds to get back.
So the round trip is the wait in the queue plus `delay`.
"""

import random
import time


class Link:
    def __init__(self, peer, rate, delay, buffer=0.1, loss=0.0, seed=1):
        self.peer = peer
        self.rate = rate / 8      # bytes per second
        self.delay = delay        # seconds, also the round trip of an empty link
        self.buffer = buffer      # seconds of queue before the tail drops
        self.loss = loss          # chance that a packet is lost at random
        self.rng = random.Random(seed)
        self.free_at = 0.0        # when the link has finished with everything queued so far
        self.opened = time.monotonic()
        self.delivered = []       # (time, payload bytes, seconds spent in the queue)
        self.dropped = []         # (time, "queue" or "random")
        self.arrived = 0          # DATA packets that reached the link
        peer.delay = delay
        peer.accept = self.arrive

    def set(self, rate=None, delay=None):
        """Change the link while it's in use."""
        if rate is not None:
            self.rate = rate / 8
        if delay is not None:
            self.delay = delay
            self.peer.delay = delay

    def arrive(self, pkt):
        now = pkt.at
        pkt.reached_link = now
        self.arrived += 1
        if self.loss and self.rng.random() < self.loss:
            self.dropped.append((now, "random"))
            return None
        leaves = max(now, self.free_at) + len(pkt.raw) / self.rate
        if leaves - now > self.buffer:
            self.dropped.append((now, "queue"))
            return None
        self.free_at = leaves
        self.peer.schedule(leaves, lambda: self.deliver(pkt, leaves - now))
        return None

    def deliver(self, pkt, waited):
        first = pkt.seq not in self.peer.held
        pkt.at = time.monotonic()  # the receiver's clock starts here, for ack_delay
        self.peer.keep(pkt)
        if first:
            self.delivered.append((pkt.at, len(pkt.payload), waited))
        self.peer.send_ack()

    # --- what happened -------------------------------------------------------

    def goodput(self, start, end):
        """Bits per second of new stream data that reached the receiver between two moments,
        given in seconds since the link opened."""
        low, high = self.opened + start, self.opened + end
        return sum(size for at, size, _ in self.delivered if low <= at < high) * 8 / (end - start)

    def waits(self, start, end):
        low, high = self.opened + start, self.opened + end
        return sorted(waited for at, _, waited in self.delivered if low <= at < high)

    def drops(self, start, end, kind=None):
        low, high = self.opened + start, self.opened + end
        return sum(1 for at, why in self.dropped if low <= at < high and kind in (None, why))

    def elapsed(self):
        return time.monotonic() - self.opened
