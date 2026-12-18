"""Stage 3: window and cumulative ACKs. SPEC.org sections 5, 6, 7.3, and 8.

The receiver keeps packets that arrive early and delivers them in order; it ACKs at the right
moments. The sender keeps several packets in flight and reads cumulative ACKs. Selective ACKs
(the bitmap) and measured timeouts come in stage 4: every case here passes for a receiver that
sends no bitmap and for a sender with a fixed 200 ms timeout.

Receiver groups come first, then the sender group. Each case adds one behaviour.
"""

import random
import time

from ..harness import Fail, next_step
from ..registry import case, group
from .s0_refresher import pattern
from .s2_stop_and_wait import (ACK_WAIT, CUM_MOVES, CUM_MOVES_SHOULD, FIN, RECEIVER_EXIT, SENDER_EXIT, as_client,
                               as_server, deliver, expect_exit, expect_output, get_stream, next_ack)

GUIDE = "guide/3-window"
BEEJ = "https://beej.us/guide/bgnet/html/"
RFC9293 = "https://www.rfc-editor.org/rfc/rfc9293.html"
SEQ_NUMBERS = ("RFC 9293 (TCP), section 3.4: Sequence Numbers", RFC9293 + "#section-3.4")
MANAGING_WINDOW = ("RFC 9293 (TCP), section 3.8.6: Managing the Window", RFC9293 + "#section-3.8.6")
DELAYED_ACKS = ("RFC 9293 (TCP), section 3.8.6.3: Delayed Acknowledgments, When to Send an ACK Segment",
                RFC9293 + "#section-3.8.6.3")
BLOCKING = ("Beej's Guide 7.1: Blocking", BEEJ + "#blocking")
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
RECVFROM = ("Beej's Guide 9.18: recv(), recvfrom()", BEEJ + "#recvman")

group("3", "Window and cumulative ACKs")
group("3.1", "Receiver: keeping packets that arrive early", chapter=f"{GUIDE}/3.1-receiver-keeping-early-packets.org",
      spec="6.1, 6.3, 8", reading=[SEQ_NUMBERS, MANAGING_WINDOW, RECVFROM])
group("3.2", "Receiver: when to ACK", chapter=f"{GUIDE}/3.2-receiver-when-to-ack.org",
      spec="6.2, 10", reading=[DELAYED_ACKS, POLL])
group("3.3", "Sender: several packets in flight", chapter=f"{GUIDE}/3.3-sender-window.org",
      spec="5, 7.3, 8", reading=[MANAGING_WINDOW, BLOCKING, POLL])

PROMPT = 0.025  # seconds an ACK may take where the spec says "at once" or "within 2 ms"


def line(seq):
    return b"%04d\n" % seq


def send_all(t, peer, seqs, payload, until_cum, timeout=5.0, hint=None):
    """Send the given seqs in order, then keep resending whatever the testee's ACKs still show
    as missing until cum reaches `until_cum`. A small socket buffer on the testee's side may
    drop part of a burst, and that's not what these cases are about."""
    for count, seq in enumerate(seqs):
        peer.send_data(seq, payload(seq))
        if count % 32 == 31:
            peer.pump(0.002)
    deadline = time.monotonic() + timeout
    wanted = set(seqs)
    while not peer.pump(0.05, lambda: peer.acked >= until_cum):
        if time.monotonic() > deadline:
            t.check_alive()
            raise Fail(f"cum never reached {until_cum}, the last ACK had cum={peer.acks[-1].cum if peer.acks else 'nothing'}",
                       hint or KEEP_EARLY, f"moved cum up to {until_cum} once every packet below it had arrived, in whatever order")
        last = peer.acks[-1] if peer.acks else None
        for seq in sorted(wanted):
            if last is None or not last.has(seq):
                peer.send_data(seq, payload(seq))


def finish(t, testee, peer, fin_seq, expected):
    """Send the FIN until it's ACKed, then check the exit status and stdout."""
    deadline = time.monotonic() + 3.0
    while peer.acked <= fin_seq:
        peer.send_data(fin_seq, b"", FIN)
        peer.pump(0.1, lambda: peer.acked > fin_seq)
        if time.monotonic() > deadline:
            t.check_alive()
            raise Fail(f"the FIN on seq={fin_seq} was sent repeatedly for 3 s and never ACKed",
                       "once everything before it has arrived, the FIN is stored and ACKed like any DATA packet; "
                       "its seq has to be before the limit you announce, so the limit moves up as the stream is "
                       "written out (spec 8, 9)",
                       f"ACKed the FIN on seq {fin_seq} with cum={fin_seq + 1}")
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, expected)


# --- 3.1 receiver: keeping packets that arrive early -------------------------

KEEP_EARLY = ("a packet that arrives ahead of a gap is stored, not dropped; once the gap is filled, cum moves past "
              "the filled seq and every stored packet right after it (spec 6.1, 6.3)")
DELIVER_KEPT = ("once the gap is filled, the stored payloads go to stdout too, in seq order, right after the payload "
                "that filled the gap (spec 6.1)")


def early_then_fill(peer):
    """seq 0 in order, seq 2 early, then seq 1. Returns the ACK that should say cum=3."""
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, line(0))
    peer.send_data(2, line(2))
    with next_step("a packet that arrives ahead of a gap gets an ACK at once, and cum stays at the first missing "
                   "seq (spec 6.2, 6.3)", "answered seq 2, which arrived ahead of seq 1, with an ACK that says cum=1"):
        peer.wait_ack("ACK with cum=1 after the early packet", ACK_WAIT, lambda ack: ack.cum == 1)
    peer.send_data(1, line(1))
    return peer.wait_ack("ACK with cum=3 once seq=1 filled the gap", ACK_WAIT, lambda ack: ack.cum == 3)


@case("3.1.1", "a packet that arrives early is kept", role="recv", spec="6.1, 6.3", next=KEEP_EARLY,
      should="kept seq 2, which arrived before seq 1, and said cum=3 once seq 1 had arrived")
def early_kept(t):
    """After seq 0, the suite sends seq 2 and then seq 1. Stage 2 let the receiver drop the early
    packet. Now it has to hold on to it: the ACK after seq 1 must have cum=3 without seq 2 being
    sent again. What reaches stdout is the next case."""
    _, peer = as_client(t)
    early_then_fill(peer)


@case("3.1.2", "a kept packet's payload reaches stdout in its place", role="recv", spec="6.1", next=DELIVER_KEPT,
      should="written the payload of the kept seq 2 to stdout right after the payload of seq 1")
def early_written(t):
    """The same packets as in 3.1.1, then the FIN on seq 3. stdout must hold the payloads of
    seq 0, 1, and 2 in that order: the stored packet goes out once the gap before it is filled."""
    testee, peer = as_client(t)
    with next_step(KEEP_EARLY, "kept seq 2, which arrived before seq 1, and said cum=3 once seq 1 had arrived"):
        early_then_fill(peer)
    with next_step("a FIN right after the filled gap is stored and ACKed like any DATA packet (spec 9)",
                   "ACKed the FIN on seq 3 with cum=4"):
        deliver(peer, 3, b"", FIN)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"".join(line(seq) for seq in range(3)), hint=DELIVER_KEPT)


KEPT_TWICE = ("a packet the receiver already holds is a duplicate as well: ACK it, but don't store it or write it a "
              "second time (spec 6.1)")


@case("3.1.3", "a kept packet that arrives twice is written once", role="recv", spec="6.1", next=KEPT_TWICE,
      should="written the payload of seq 2 to stdout once, although it arrived twice before seq 1")
def early_duplicate(t):
    """After seq 0, the suite sends seq 2 twice, then seq 1 and the FIN on seq 3. Both copies of
    seq 2 must be ACKed with cum=1, and stdout must hold every payload exactly once."""
    testee, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, line(0))
    for copy in ("first", "second"):
        peer.send_data(2, line(2))
        with next_step("a packet ahead of a gap gets an ACK at once, also when it is a copy of one already stored "
                       "(spec 6.2)", f"answered the {copy} copy of seq 2 with an ACK that says cum=1"):
            ack = next_ack(t, peer, f"after the {copy} copy of seq=2")
        t.check(ack.cum == 1, f"after the {copy} copy of seq=2 the ACK says cum={ack.cum}, expected 1", KEEP_EARLY)
    peer.send_data(1, line(1))
    with next_step(KEEP_EARLY, "said cum=3 once seq 1 had filled the gap"):
        peer.wait_ack("ACK with cum=3 once seq=1 filled the gap", ACK_WAIT, lambda ack: ack.cum == 3)
    with next_step("a FIN right after the filled gap is stored and ACKed like any DATA packet (spec 9)",
                   "ACKed the FIN on seq 3 with cum=4"):
        deliver(peer, 3, b"", FIN)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"".join(line(seq) for seq in range(3)), extra=KEPT_TWICE)


@case("3.1.4", "six packets in reverse order come out in the right order", role="recv", spec="6.1, 9",
      next="several packets can wait for the same gap, the FIN among them: keep each one, and when the gap is "
           "filled, deliver them all in seq order and only then end the stream (spec 6.1, 9)",
      should="kept the FIN and seq 4 to 1 while seq 0 was missing, said cum=6 once seq 0 arrived, and written the "
             "five payloads in seq order")
def reverse_order(t):
    """The suite sends the FIN on seq 5 first, then seq 4, 3, 2, 1, and finally seq 0. The ACK
    after seq 0 must have cum=6, and stdout must have the five payloads in stream order."""
    testee, peer = as_client(t)
    peer.send_data(5, b"", FIN)
    for seq in (4, 3, 2, 1):
        peer.send_data(seq, line(seq))
    peer.pump(0.05)
    t.check(testee.alive(), f"the testee {testee.describe_exit()} when the FIN arrived ahead of everything else",
            "a FIN that arrives early is kept like any early packet; the stream only ends once everything before "
            "it has been delivered (spec 9)", "kept running while the packets before the FIN were missing")
    peer.send_data(0, line(0))
    peer.wait_ack("ACK with cum=6 once seq=0 arrived", ACK_WAIT, lambda ack: ack.cum == 6)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"".join(line(seq) for seq in range(5)))


@case("3.1.5", "a whole window waits for one missing packet", role="recv", spec="6.1, 8",
      next="the receiver has room for a whole window of packets: 1024 at the start, from cum up to the limit it "
           "announced (spec 6.1, 8)",
      should="kept all 1023 packets after the missing seq 0, said cum=1024 once seq 0 arrived, and written all "
             "1024 payloads in order")
def full_window(t):
    """The suite sends seq 1 through 1023 and holds back seq 0. That's everything the initial
    window of 1024 packets allows. When seq 0 finally arrives, cum must jump to 1024, and stdout
    must have all 1024 payloads in order."""
    testee, peer = as_client(t)
    for seq in range(1, 1024):
        peer.send_data(seq, line(seq))
        if seq % 16 == 0:
            peer.pump(0.002)  # a gentle pace, so a small socket buffer doesn't overflow
    peer.pump(0.05)
    t.check_alive()
    t.check(peer.acked == 0, f"cum is {peer.acked} although seq=0 was never sent",
            "cum is the first seq still missing; as long as seq 0 hasn't arrived, cum is 0 (spec 6.3)",
            "kept cum at 0 while seq 0 was missing")
    peer.send_data(0, line(0))
    peer.wait_ack("ACK with cum=1024 once seq=0 arrived", 0.5, lambda ack: ack.cum == 1024)
    finish(t, testee, peer, 1024, b"".join(line(seq) for seq in range(1024)))


AT_LIMIT = ("a packet whose seq isn't before the limit you announced is discarded: it isn't stored and doesn't move "
            "cum, but it still gets an ACK at once (spec 6.1, 6.2, 8)")
BELOW_LIMIT = ("cum got stuck below the limit: every packet below the limit is stored, and a packet at the limit is "
               "not stored at all, not even in the place of another packet (spec 6.1, 8)")
LIMIT_OUTPUT = ("the packet at the limit must not be stored, not even in the place of another packet: here its "
                "payload, or the gap it left, shows up in the output (spec 6.1, 8)")


def packet_at_limit(t, peer):
    """After seq 0, send the packet that sits exactly at the announced limit. Returns the limit."""
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        limit = deliver(peer, 0, line(0)).limit
    t.log(f"the testee announced limit={limit}")
    peer.send_data(limit, line(limit))
    with next_step(AT_LIMIT, f"answered the packet with seq {limit}, which is at the limit, with an ACK"):
        peer.wait_ack("ACK after a packet at the limit", ACK_WAIT, lambda ack: True)
    return limit


def check_not_kept(t, peer, limit, cum):
    peer.pump(0.1)
    t.check(peer.acked == cum, f"cum went to {peer.acked}: the packet with seq={limit} was kept although the "
            f"limit was {limit}", AT_LIMIT, f"discarded the packet with seq {limit}, which was at the limit, so that "
            f"cum stopped at {cum}")


@case("3.1.6", "a packet at the limit is not kept", role="recv", spec="6.1, 8", next=AT_LIMIT,
      should="discarded the packet whose seq equals the announced limit, and stored everything below it")
def beyond_limit(t):
    """After seq 0 the suite reads the limit from the ACK and sends the packet with exactly that
    seq, which is the first one the receiver said it won't take. Then it fills in everything
    below and puts the FIN on the seq right before the limit. cum must stop right at the limit:
    had the receiver kept that packet, cum would go one further. stdout must hold the stream up
    to the FIN, without the payload of the packet at the limit."""
    testee, peer = as_client(t)
    limit = packet_at_limit(t, peer)
    send_all(t, peer, range(1, limit - 1), line, until_cum=limit - 1, hint=BELOW_LIMIT)
    peer.send_data(limit - 1, b"", FIN)
    with next_step("a FIN right after the last stored packet is stored and ACKed like any DATA packet (spec 9)",
                   f"ACKed the FIN on seq {limit - 1} with cum={limit}"):
        peer.wait_ack(f"ACK with cum={limit} or more after the FIN", ACK_WAIT, lambda ack: ack.cum >= limit)
    check_not_kept(t, peer, limit, limit)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"".join(line(seq) for seq in range(limit - 1)), hint=LIMIT_OUTPUT)


@case("3.1.7", "once the limit has moved past it, that packet is accepted", role="recv", spec="8",
      next="the limit moves forward as the stream is written out: it is the first seq not yet written plus the "
           "window, so once cum has moved, a packet that was at the old limit is welcome (spec 8)",
      should="accepted the packet at the old limit when it was sent again after cum had reached that limit")
def limit_moves(t):
    """After seq 0 the suite sends the packet at the announced limit, as in 3.1.6, and then
    everything below it. cum must stop at the limit. Then the suite sends the packet at the old
    limit again, every 100 ms for up to 3 s. By now the earlier packets have been written out and
    the limit has moved, so the packet must be accepted and cum must move past it. A FIN ends
    the stream, and stdout must hold every payload up to the one at the old limit."""
    testee, peer = as_client(t)
    limit = packet_at_limit(t, peer)
    send_all(t, peer, range(1, limit), line, until_cum=limit, hint=BELOW_LIMIT)
    check_not_kept(t, peer, limit, limit)
    deadline = time.monotonic() + 3.0
    while peer.acked <= limit:
        peer.send_data(limit, line(limit))
        peer.pump(0.1, lambda: peer.acked > limit)
        t.check_alive()
        t.check(time.monotonic() < deadline, f"seq={limit} was never accepted, although the application had 3 s to "
                "read and move the limit")
    finish(t, testee, peer, limit + 1, b"".join(line(seq) for seq in range(limit + 1)))


@case("3.1.8", "300 shuffled packets come out in order", role="recv", spec="6.1",
      next="every packet that arrives, in whatever order, is stored once and delivered in seq order; cum moves "
           "past every run of stored packets (spec 6.1, 6.3)",
      should="written all 300 payloads to stdout in seq order, each once, although they arrived shuffled")
def shuffled(t):
    """The suite sends 300 packets in a fixed pseudo-random order, each of them once unless the
    ACKs show it's missing. stdout must have the stream in order."""
    testee, peer = as_client(t)
    order = list(range(300))
    random.Random(3).shuffle(order)
    send_all(t, peer, order, line, until_cum=300)
    finish(t, testee, peer, 300, b"".join(line(seq) for seq in range(300)))


# --- 3.2 receiver: when to ACK -----------------------------------------------

def prompt_ack(peer, what, match, sent_at, hint):
    ack = peer.wait_ack(what, ACK_WAIT, match)
    took = (ack.at - sent_at) * 1000
    if took > PROMPT * 1000:
        raise Fail(f"the {what} took {took:.0f} ms, the limit here is {PROMPT * 1000:.0f} ms", hint)
    return ack


ACK_SOON = ("every DATA packet is ACKed no more than 2 ms after it arrives; holding an ACK back to save packets "
            "is fine only within that time (spec 6.2)")


@case("3.2.1", "a lone packet is ACKed within 25 ms", role="recv", spec="6.2", next=ACK_SOON,
      should="ACKed the DATA packet within 25 ms of its arrival")
def ack_delay_bound(t):
    """The spec gives the receiver 2 ms to ACK a packet. The suite sends one DATA packet and
    accepts up to 25 ms to leave room for scheduling."""
    _, peer = as_client(t)
    prompt_ack(peer, "ACK with cum=1", lambda ack: ack.cum == 1, peer.send_data(0, b"hello"), ACK_SOON)


@case("3.2.2", "a gap is reported right away", role="recv", spec="6.2",
      next="a packet that isn't the one right after the highest seq so far opens a gap: ACK it at once, without "
           "waiting for more packets (spec 6.2)",
      should="ACKed seq 2, which opened a gap, within 25 ms, with cum=1")
def ack_on_gap(t):
    """After seq 0 the suite sends seq 2. The sender needs to hear about the hole quickly, so an
    ACK with cum=1 must arrive within 25 ms."""
    _, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, b"zero")
    prompt_ack(peer, "ACK after a gap opened", lambda ack: ack.cum == 1, peer.send_data(2, b"two"),
               "a packet that opens a gap is ACKed at once (spec 6.2)")


@case("3.2.3", "a filled gap is reported right away", role="recv", spec="6.2",
      next="a packet that fills a gap is ACKed at once, without waiting for more packets (spec 6.2)",
      should="ACKed seq 1, which filled the gap, within 25 ms, with cum=3")
def ack_on_fill(t):
    """With seq 0 and seq 2 in place, the suite sends seq 1. An ACK with cum=3 must arrive within
    25 ms."""
    _, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, b"zero")
    peer.send_data(2, b"two")
    with next_step("a packet that opens a gap is ACKed at once (spec 6.2)", "ACKed seq 2 with cum=1"):
        peer.wait_ack("ACK with cum=1 after the early packet", ACK_WAIT, lambda ack: ack.cum == 1)
    prompt_ack(peer, "ACK after the gap was filled", lambda ack: ack.cum == 3, peer.send_data(1, b"one"),
               "a packet that fills a gap is ACKed at once (spec 6.2)")


@case("3.2.4", "eight packets in a row are ACKed right away", role="recv", spec="6.2",
      next="after 8 DATA packets since the last ACK, ACK at once (spec 6.2)",
      should="ACKed the eighth of eight packets in a row within 25 ms, with cum=8")
def ack_every_eight(t):
    """The suite sends seq 0 through 7 back to back. An ACK with cum=8 must arrive within 25 ms of
    the last one."""
    _, peer = as_client(t)
    for seq in range(8):
        sent_at = peer.send_data(seq, line(seq))
    prompt_ack(peer, "ACK with cum=8", lambda ack: ack.cum == 8, sent_at,
               "after 8 DATA packets since the last ACK, ACK at once (spec 6.2)")


@case("3.2.5", "an idle receiver stays quiet", role="recv", spec="10",
      next="while nothing arrives, the receiver sends nothing, except the keepalive: an ACK after 1 s without "
           "sending anything (spec 6.2, 10)",
      should="sent at most two ACKs in 700 ms during which nothing arrived")
def idle_quiet(t):
    """After one packet has been ACKed, the suite sends nothing for 700 ms. At most two ACKs may
    arrive in that time. The only reason to ACK while nothing happens is the keepalive, once a
    second."""
    _, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, b"hello")
    peer.pump(0.05)
    start = len(peer.acks)
    peer.pump(0.7)
    count = len(peer.acks) - start
    t.check(count <= 2, f"{count} ACKs arrived in 700 ms although nothing was sent")


# --- 3.3 sender: several packets in flight -----------------------------------

IN_FLIGHT = ("send the next packet without waiting for the ACK of the one before, as long as its seq is before the "
             "limit (1024 until the first ACK says otherwise) (spec 5, 8)")
WINDOW_ACKS = ("with several packets in flight, an ACK covers every packet whose seq is before its cum: those are "
               "done, the rest stay in flight, and the window moves on to new data (spec 5)")


def windowed_sender(t, stdin, delay=0.0):
    testee, peer = as_server(t, stdin, delay=delay)
    peer.started = time.monotonic()
    return testee, peer


def lose_first_copy(peer, seqs):
    """Treat the first copy of each of these seqs as lost. Returns the list of dropped packets."""
    pending = set(seqs)
    dropped = []

    def accept(pkt):
        if pkt.seq in pending:
            pending.discard(pkt.seq)
            dropped.append(pkt)
            return False
        return True

    peer.accept = accept
    return dropped


@case("3.3.1", "a second packet goes out before the first is ACKed", role="send", spec="5", next=IN_FLIGHT,
      should="sent seq 1 while seq 0 was still unACKed")
def two_in_flight(t):
    """The testee gets 5000 bytes on stdin. The suite ACKs nothing. Within 1 s of the first DATA
    packet, DATA seq 1 must arrive. A sender that waits for each ACK only ever sends seq 0."""
    testee, peer = windowed_sender(t, pattern(5000, seed=9))
    peer.on_kept = None
    with next_step("after the handshake, send the first bytes of stdin as DATA seq 0 (spec 5)",
                   "sent DATA seq 0 within 1 s of the handshake"):
        peer.wait_data("DATA seq=0", 1.0, lambda pkt: pkt.seq == 0)
    peer.wait_data("DATA seq=1 before any ACK", 1.0, lambda pkt: pkt.seq == 1)


@case("3.3.2", "several packets are in flight at once", role="send", spec="5", next=IN_FLIGHT,
      should="sent at least 8 different seqs within 120 ms while no ACK had come")
def many_in_flight(t):
    """The testee gets 20,000 bytes, which is 17 packets. The suite ACKs nothing. Within 120 ms,
    before any retransmission timer can fire, at least 8 different seqs must have arrived. The
    next cases need 8 packets in flight."""
    _, peer = windowed_sender(t, pattern(20_000))
    peer.on_kept = None
    peer.pump(0.12)
    t.check_alive()
    seqs = sorted({pkt.seq for pkt in peer.data})
    t.check(len(seqs) >= 8, f"only seq {', '.join(map(str, seqs)) or 'nothing'} arrived in 120 ms without ACKs, "
            "expected at least 8 packets in flight")


@case("3.3.3", "with several packets in flight, the whole stream gets through", role="send", spec="5, 9",
      next=WINDOW_ACKS,
      should="sent all 20,000 bytes with several packets in flight, ended with a FIN, and exited with status 0 "
             "once everything was ACKed")
def window_stream(t):
    """The testee gets 20,000 bytes. The suite ACKs every packet as it arrives, so each ACK covers
    one more packet while others are still in flight. The stream must be complete within 5 s,
    and the testee must exit with status 0. If it is silent for 3 s, the case stops there."""
    data = pattern(20_000, seed=5)
    testee, peer = windowed_sender(t, data)
    get_stream(t, testee, peer, data, 5.0, idle=3.0, incomplete=WINDOW_ACKS)
    expect_exit(t, testee, peer, running=SENDER_EXIT)


@case("3.3.4", "one cumulative ACK settles everything below it", role="send", spec="5", next=WINDOW_ACKS,
      should="treated all 8 packets below cum=8 as done after a single ACK, and never sent them again")
def cumulative_ack(t):
    """The suite stays quiet until 8 packets have arrived and then sends a single ACK with cum=8.
    After that, none of the first 8 packets may be sent again. The rest of the stream is ACKed
    normally and must arrive complete."""
    data = pattern(30_000, seed=1)
    testee, peer = windowed_sender(t, data)
    peer.on_kept = None
    if not peer.pump(0.15, lambda: peer.cum >= 8):
        t.check_alive()
        raise Fail(f"only {peer.cum} packets arrived in order within 150 ms without ACKs, the case needs 8", IN_FLIGHT,
                   "sent seq 0 to 7 within 150 ms without waiting for ACKs")
    settled = peer.cum
    peer.send_ack()
    acked_at = time.monotonic()
    peer.on_kept = peer.send_ack

    def check_settled():
        again = sorted({pkt.seq for pkt in peer.data if pkt.seq < settled and pkt.at > acked_at + 0.01})
        t.check(not again, f"seq {', '.join(map(str, again))} {'was' if len(again) == 1 else 'were'} sent again after an "
                f"ACK with cum={settled}",
                "one ACK covers every packet before its cum, not just the oldest one, and also when cum jumps by "
                "more than one: all of them are done and are never resent (spec 5)")

    peer.pump(0.4, peer.stream_done)  # longer than a 200 ms timeout: a resend of seq 0 to 7 would show by now
    check_settled()
    get_stream(t, testee, peer, data, 5.0, idle=3.0, incomplete=WINDOW_ACKS)
    # The stream can be complete before a 200 ms timer has fired, so keep listening past it: a
    # sender that didn't take the ACK as covering seq 0 to 7 resends them when its timer fires.
    peer.pump(0.45)
    check_settled()


KEEP_FULL = ("keep the window full: send new packets whenever ACKs make room, without waiting for each round trip; "
             "the limit allows 1024 packets in flight (spec 5, 8)")


@case("3.3.5", "1 MiB crosses a 20 ms path in under 6 s", role="send", spec="5", next=KEEP_FULL,
      should="delivered 1 MiB over a path with a 20 ms delay within 6 s, and exited with status 0")
def window_throughput(t):
    """Everything the suite sends, ACKs included, takes 20 ms to reach the testee. One packet per
    round trip would need about 18 s for 1 MiB. With a window it's a matter of a second or two.
    The stream must be complete within 6 s."""
    data = pattern(1 << 20, seed=2)
    testee, peer = windowed_sender(t, data, delay=0.02)
    get_stream(t, testee, peer, data, 6.0, idle=3.0, incomplete=KEEP_FULL)
    expect_exit(t, testee, peer, running=SENDER_EXIT)


WINDOW_TIMER = ("when no ACK has acknowledged anything new for the timeout (200 ms here), resend the packets in "
                "flight that have waited longer than that, the oldest unACKed one included, not only the last one "
                "sent (spec 7.3)")


@case("3.3.6", "a packet lost in the middle of the window is resent by the timer", role="send", spec="7.3",
      next=WINDOW_TIMER,
      should="resent seq 5, whose first copy was lost while later packets got through, and completed the stream")
def window_timer(t):
    """The testee gets 24,000 bytes. The suite treats the first copy of seq 5 as lost and ACKs
    everything it keeps, so cum stays at 5 while the later packets arrive. Only the timer can
    repair this without a bitmap. Resending the later packets too is fine for now. The stream
    must be complete within 5 s; if the testee is silent for 3 s, the case stops there."""
    data = pattern(24_000, seed=7)
    testee, peer = windowed_sender(t, data)
    lose_first_copy(peer, [5])
    get_stream(t, testee, peer, data, 5.0, idle=3.0, incomplete=WINDOW_TIMER)
