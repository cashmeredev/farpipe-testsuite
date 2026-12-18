"""Stage 4: selective ACKs and loss detection. SPEC.org sections 3.2, 5, and 7.

The receiver adds a bitmap of the packets it holds above cum. The sender reads it, measures the
round trip, and detects loss from ACKs and by timeout. The receiver group comes first, then the
sender groups. Each case adds one behaviour.
"""

import time

from ..harness import next_step
from ..registry import case, group
from .s0_refresher import pattern
from .s2_stop_and_wait import ACK_WAIT, CUM_MOVES, CUM_MOVES_SHOULD, SHORT, as_client, deliver, get_stream
from .s3_window import lose_first_copy, windowed_sender

GUIDE = "guide/4-loss-detection"
BEEJ = "https://beej.us/guide/bgnet/html/"
RFC = "https://www.rfc-editor.org/rfc/"
SERIALIZATION = ("Beej's Guide 7.5: Serialization, how to pack data", BEEJ + "#serialization")
SACK_INTRO = ("RFC 2018 (TCP selective acknowledgment), section 1: Introduction", RFC + "rfc2018.html#section-1")
SACK_SENDER = ("RFC 2018, section 5: Interpreting the Sack Option and Retransmission Strategy",
               RFC + "rfc2018.html#section-5")
RTO_BASIC = ("RFC 6298 (TCP retransmission timer), section 2: The Basic Algorithm", RFC + "rfc6298.html#section-2")
RTO_SAMPLES = ("RFC 6298, section 3: Taking RTT Samples", RFC + "rfc6298.html#section-3")
RTO_TIMER = ("RFC 6298, section 5: Managing the RTO Timer", RFC + "rfc6298.html#section-5")
QUIC_ACK_LOSS = ("RFC 9002 (QUIC loss detection), section 6.1: Acknowledgment-Based Detection",
                 RFC + "rfc9002.html#section-6.1")
QUIC_RTT = ("RFC 9002, section 5: Estimating the Round-Trip Time", RFC + "rfc9002.html#section-5")

group("4", "Selective ACKs and loss detection")
group("4.1", "Receiver: the bitmap in the ACK", chapter=f"{GUIDE}/4.1-receiver-bitmap.org",
      spec="3.2, 6.3", reading=[SACK_INTRO, SERIALIZATION])
group("4.2", "Sender: reading the bitmap", chapter=f"{GUIDE}/4.2-sender-reading-the-bitmap.org",
      spec="3.2, 5, 7.3", reading=[SACK_INTRO, SACK_SENDER])
group("4.3", "Sender: measuring the round trip", chapter=f"{GUIDE}/4.3-sender-round-trip.org",
      spec="7.1, 7.3", reading=[RTO_BASIC, RTO_SAMPLES, QUIC_RTT])
group("4.4", "Sender: loss detected from ACKs", chapter=f"{GUIDE}/4.4-sender-loss-from-acks.org",
      spec="7.2", reading=[QUIC_ACK_LOSS])
group("4.5", "Sender: loss detected by timeout", chapter=f"{GUIDE}/4.5-sender-loss-by-timeout.org",
      spec="7.3", reading=[RTO_TIMER])


# --- 4.1 receiver: the bitmap in the ACK -------------------------------------

BITMAP = ("after the 20-byte body, an ACK carries a bitmap of the packets held above cum: bit i stands for seq "
          "cum+1+i, nbits is the bitmap's length in bits, rounded up to a multiple of 8, and the ACK grows by "
          "nbits/8 bytes (spec 3.2)")
BIT_ORDER = ("bit 0 is the most significant bit of the first byte (0x80), bit 7 the least significant (0x01), "
             "and bit 8 the most significant bit of the second byte (spec 3.2)")
BIT_ZERO = "bit 0 stands for seq cum+1, not cum: cum itself is missing by definition and has no bit (spec 3.2)"
BITMAP_BITS = ("set exactly the bits of the packets held above cum: bit i for seq cum+1+i, nothing for packets "
               "that haven't arrived (spec 3.2)")
BITMAP_REBASE = ("the bitmap always counts from the current cum: when cum moves, bit 0 is the seq right after the "
                 "new cum (spec 3.2)")


def bits(data):
    """The indices of the bits set in `data`, bit 0 being the high bit of the first byte."""
    return {index * 8 + bit for index, byte in enumerate(data) for bit in range(8) if byte & (0x80 >> bit)}


def reversed_bits(data):
    return bytes(int(f"{byte:08b}"[::-1], 2) for byte in data)


def expect_bitmap(t, ack, cum, bitmap, hint=BITMAP_BITS):
    """Check cum, nbits, the ACK's length, and the bitmap. `hint` is the next step for wrong bits
    that don't look like one of the usual mistakes."""
    nbits = len(bitmap) * 8
    t.check(ack.cum == cum, f"the ACK has cum={ack.cum}, expected {cum}",
            "cum is the first seq still missing (spec 6.3)")
    t.check(ack.nbits != 0 or nbits == 0, f"the ACK has nbits=0, but packets above cum={cum} have arrived", BITMAP)
    if not nbits:
        nbits_hint = "with nothing held above cum there is no bitmap: nbits is 0 (spec 3.2)"
    elif ack.nbits * 8 == nbits:
        nbits_hint = "nbits counts bits, not bytes: one bitmap byte is nbits=8 (spec 3.2)"
    else:
        nbits_hint = ("nbits runs from cum+1 up to the highest seq held, however far that is, rounded up to a "
                      "multiple of 8, at most 8192 (spec 3.2)")
    t.check(ack.nbits == nbits, f"the ACK has nbits={ack.nbits}, expected {nbits}", nbits_hint)
    t.check(len(ack.pkt.raw) == 36 + len(bitmap),
            f"the ACK is {len(ack.pkt.raw)} bytes long, expected {36 + len(bitmap)} for nbits={nbits}",
            "the bitmap follows the 20-byte body and is exactly nbits/8 bytes long; nothing comes after it "
            "(spec 3.2)")
    got = ack.bitmap[:len(bitmap)]
    if got == bitmap:
        return
    if got == reversed_bits(bitmap):
        hint = BIT_ORDER
    elif bits(got) == {bit + 1 for bit in bits(bitmap)} or bits(got) == {bit - 1 for bit in bits(bitmap)}:
        hint = BIT_ZERO
    t.check(False, f"the bitmap is {got.hex() or 'empty'}, expected {bitmap.hex() or 'empty'}", hint)


def send_above(peer, seqs):
    """Send packets above a gap and return the ACK that answers the last one."""
    for seq in seqs:
        txn = peer.next_txn
        peer.send_data(seq, b"%d" % seq)
        ack = peer.wait_ack(f"ACK after DATA seq={seq}", ACK_WAIT, lambda ack: ack.txn >= txn)
    return ack


def gap_at_one(peer):
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, b"0")


@case("4.1.1", "a packet above a gap gives the ACK a one-byte bitmap", role="recv", spec="3.2", next=BITMAP,
      should="answered seq 2, which arrived above cum=1, with a 37-byte ACK that says nbits=8")
def bitmap_size(t):
    """After seq 0, the suite sends seq 2. The ACK must have cum=1, nbits=8, and one bitmap byte
    after the body, 37 bytes in all. Which bit is set is the next case."""
    _, peer = as_client(t)
    gap_at_one(peer)
    ack = send_above(peer, [2])
    expect_bitmap(t, ack, 1, ack.bitmap[:1] if ack.nbits == 8 and len(ack.bitmap) >= 1 else bytes(1))


@case("4.1.2", "the first seq after cum is the high bit of the first byte", role="recv", spec="3.2", next=BIT_ORDER,
      should="set the bitmap to 80 for seq 2 above cum=1: bit 0, the most significant bit of the first byte")
def bitmap_one(t):
    """After seq 0, the suite sends seq 2. The ACK must have cum=1, nbits=8, and a one-byte bitmap
    of 80: bit 0 stands for seq cum+1, which is seq 2, and it's the high bit of the first byte."""
    _, peer = as_client(t)
    gap_at_one(peer)
    expect_bitmap(t, send_above(peer, [2]), 1, bytes([0x80]), BIT_ORDER)


@case("4.1.3", "the bitmap matches what arrived, bit for bit", role="recv", spec="3.2", next=BITMAP_BITS,
      should="sent nbits=16 and the bitmap d1 81 for seq 2, 3, 5, 9, 10, and 17 above cum=1")
def bitmap_pattern(t):
    """After seq 0, the suite sends seq 2, 3, 5, 9, 10, and 17. With cum=1 those are bits 0, 1, 3,
    7, 8, and 15, so the ACK must have nbits=16 and the bitmap d1 81."""
    _, peer = as_client(t)
    gap_at_one(peer)
    expect_bitmap(t, send_above(peer, [2, 3, 5, 9, 10, 17]), 1, bytes([0xD1, 0x81]))


@case("4.1.4", "when cum moves, the bitmap moves with it", role="recv", spec="3.2", next=BITMAP_REBASE,
      should="said cum=4 once seq 1 filled the first gap, with the bitmap 8c 08 counted from seq 5")
def bitmap_rebased(t):
    """Same packets as before, and then seq 1 fills the first gap. cum jumps to 4, and the bitmap
    now counts from seq 5: seq 5, 9, 10, and 17 are bits 0, 4, 5, and 12, which is 8c 08."""
    _, peer = as_client(t)
    gap_at_one(peer)
    with next_step(BITMAP_BITS, "sent the bitmap d1 81 while cum was 1"):
        send_above(peer, [2, 3, 5, 9, 10, 17])
    peer.send_data(1, b"1")
    with next_step("a packet that fills the gap moves cum past every stored packet right after it (spec 6.3)",
                   "said cum=4 once seq 1 arrived"):
        ack = peer.wait_ack("ACK with cum=4 once seq=1 arrived", ACK_WAIT, lambda ack: ack.cum == 4)
    expect_bitmap(t, ack, 4, bytes([0x8C, 0x08]), BITMAP_REBASE)


@case("4.1.5", "with nothing above cum there is no bitmap", role="recv", spec="3.2",
      next="once nothing is held above cum, the bitmap is gone again: nbits is 0 and the ACK is 36 bytes (spec 3.2)",
      should="sent a 36-byte ACK with nbits=0 and cum=3 once the gap was closed")
def bitmap_gone(t):
    """The suite opens a gap with seq 2 and then closes it with seq 1. The ACK after that must have
    cum=3 and nbits=0 again."""
    _, peer = as_client(t)
    gap_at_one(peer)
    send_above(peer, [2])
    peer.send_data(1, b"1")
    with next_step("a packet that fills the gap moves cum past every stored packet right after it (spec 6.3)",
                   "said cum=3 once seq 1 arrived"):
        ack = peer.wait_ack("ACK with cum=3 once the gap was closed", ACK_WAIT, lambda ack: ack.cum == 3)
    expect_bitmap(t, ack, 3, b"")


@case("4.1.6", "a packet far above the gap gets a long bitmap", role="recv", spec="3.2",
      next="the bitmap reaches up to the highest seq held, however far that is, up to 8192 bits (spec 3.2)",
      should="sent nbits=1000 and a 125-byte bitmap with only bit 998 set, for seq 1000 above cum=1")
def bitmap_long(t):
    """After seq 0, the suite sends seq 1000. That's bit 998, so nbits must be 1000 (rounded up to
    a multiple of 8) and the bitmap 125 bytes long, all zero except for 02 in the last byte."""
    _, peer = as_client(t)
    gap_at_one(peer)
    expect_bitmap(t, send_above(peer, [1000]), 1, bytes(124) + bytes([0x02]))


# --- 4.2 sender: reading the bitmap ------------------------------------------

READ_BITMAP = ("an ACK also covers a packet through its bit in the bitmap: such a packet is done and is never resent, "
               "even while cum is stuck below it (spec 3.2, 5)")
TIMER_REPAIR = ("when no ACK has acknowledged anything new for the timeout, resend the packets in flight that have "
                "waited longer than that and that no ACK covers (spec 7.3)")


def resent(peer):
    """The seqs that arrived more than once."""
    seen, twice = set(), set()
    for pkt in peer.data:
        (twice if pkt.seq in seen else seen).add(pkt.seq)
    return sorted(twice)


def expect_resent(t, peer, expected, hint=READ_BITMAP):
    # Keep listening for a while: a needless retransmission shows up after the stream is complete.
    peer.pump(2 * peer.delay + 0.3)
    again = resent(peer)
    lost = f"only seq {', '.join(map(str, sorted(expected)))} was lost" if expected else "nothing was lost"
    t.check(again == sorted(expected), f"the testee resent seq {', '.join(map(str, again)) or 'nothing'}, but {lost}",
            hint)


@case("4.2.1", "only the missing packet is resent", role="send", spec="3.2, 5", next=READ_BITMAP,
      should="resent seq 5, whose first copy was lost, and no packet that the bitmap had already covered")
def resend_one(t):
    """The testee sends 24,000 bytes. The suite loses the first copy of seq 5 and ACKs everything
    else, each ACK carrying the bitmap. Seq 5 must be the only packet that's sent twice. If the
    testee is silent for 3 s, the case stops there."""
    data = pattern(24_000)
    testee, peer = windowed_sender(t, data)
    lose_first_copy(peer, [5])
    get_stream(t, testee, peer, data, 5.0, idle=3.0, incomplete=TIMER_REPAIR)
    expect_resent(t, peer, [5])


@case("4.2.2", "four holes, four retransmissions", role="send", spec="3.2, 5", next=READ_BITMAP,
      should="resent exactly the four lost packets, seq 3, 4, 9, and 15")
def resend_several(t):
    """The suite loses the first copies of seq 3, 4, 9, and 15 out of a 24,000-byte stream. Those
    four must be the only packets sent twice."""
    data = pattern(24_000, seed=1)
    testee, peer = windowed_sender(t, data)
    lose_first_copy(peer, [3, 4, 9, 15])
    get_stream(t, testee, peer, data, 5.0, idle=3.0, incomplete=TIMER_REPAIR)
    expect_resent(t, peer, [3, 4, 9, 15])


@case("4.2.3", "packets the bitmap covers stay settled while cum is stuck", role="send", spec="5",
      next="a packet covered by the bitmap stays done for good; when the timer fires again and again for a packet "
           "below it, only that packet is resent (spec 5, 7.3)",
      should="resent only seq 0, through several timeouts in a row, while the bitmap covered every other packet")
def bitmap_settles(t):
    """The suite loses the first three copies of seq 0. cum stays at 0 for well over half a
    second, across two timeouts, while the bitmap reports every other packet as received. Seq 0
    must be the only seq that's ever sent again."""
    data = pattern(24_000, seed=2)
    testee, peer = windowed_sender(t, data)
    copies = []

    def accept(pkt):
        if pkt.seq == 0:
            copies.append(pkt)
            return len(copies) > 3
        return True

    peer.accept = accept
    get_stream(t, testee, peer, data, 10.0, idle=3.0,
               incomplete="keep resending a packet as long as no ACK covers it, timeout after timeout (spec 7.3)")
    expect_resent(t, peer, [0], "a packet covered by the bitmap stays done for good; when the timer fires again "
                                "for a packet below it, only that packet is resent (spec 5, 7.3)")


# --- 4.3 sender: measuring the round trip ------------------------------------

RTO_FROM_RTT = ("the timeout comes from the measured round trip: srtt + 4 rttvar + 2 ms, at least 200 ms. The first "
                "sample is the handshake, the time from sending the SYN to receiving the SYNACK, so the timeout "
                "fits the path before the first ACK arrives (spec 7.1, 7.3)")


@case("4.3.1", "the timeout follows the round trip time", role="send", spec="7.1, 7.3", next=RTO_FROM_RTT,
      should="waited longer than the 220 ms round trip, measured during the handshake, before resending seq 0")
def rto_scales(t):
    """Everything the suite sends takes 220 ms to arrive, the SYNACK included, so the testee can
    measure the round trip from the very first exchange. The suite loses the first copy of every
    packet of a short stream. No ACK comes back, so only the timer can repair this. It has to
    wait longer than the round trip: the second copy of seq 0 must arrive no sooner than 300 ms
    after the first (the reference takes about 660 ms) and no later than 3 s."""
    testee, peer = windowed_sender(t, SHORT, delay=0.22)
    seen = set()

    def accept(pkt):
        first = pkt.seq not in seen
        seen.add(pkt.seq)
        return not first

    peer.accept = accept
    with next_step("after the handshake, send the first bytes of stdin as DATA seq 0 (spec 5)",
                   "sent DATA seq 0 within 1 s of the handshake"):
        first = peer.wait_data("DATA seq=0", 1.0, lambda pkt: pkt.seq == 0)
    with next_step("a packet that no ACK covers is resent once the timeout has passed (spec 7.3)",
                   "resent seq 0 within 3 s, as no ACK came for it"):
        again = peer.wait_data("second copy of DATA seq=0", 3.0, lambda pkt: pkt.seq == 0)
    gap = (again.at - first.at) * 1000
    t.check(gap >= 300, f"seq=0 was resent after {gap:.0f} ms on a path with a 220 ms round trip")
    get_stream(t, testee, peer, SHORT, 10.0, idle=3.0, incomplete=TIMER_REPAIR)


@case("4.3.2", "on a 220 ms path nothing is resent without need", role="send", spec="7.1, 7.3",
      next="a packet is resent only after the timeout, and the timeout follows the measured round trip: on a "
           "220 ms path it is well above 220 ms, so nothing is resent while the ACKs are on their way; each ACK "
           "that reports a higher txn is another round-trip sample (spec 7.1, 7.3)",
      should="sent every packet exactly once over a path with a 220 ms round trip and no loss")
def no_spurious(t):
    """Everything the suite sends takes 220 ms to arrive, the SYNACK included, so the testee can
    measure the round trip from the very first exchange. Nothing gets lost. A sender with a fixed
    200 ms timer resends everything here. The stream must arrive without a single packet being
    sent twice."""
    data = pattern(12_000)
    testee, peer = windowed_sender(t, data, delay=0.22)
    get_stream(t, testee, peer, data, 6.0, idle=3.0)
    expect_resent(t, peer, [], "a packet is resent only after the timeout, and the timeout follows the measured "
                               "round trip: on a 220 ms path it is well above 220 ms. The handshake gives the "
                               "first sample, so this holds before the first ACK arrives (spec 7.1, 7.3)")


# --- 4.4 sender: loss detected from ACKs -------------------------------------

FAST_REPAIR = ("a packet counts as lost once an ACK acknowledges a transmission whose txn is at least 3 higher "
               "than the packet's; resend it then, without waiting for the timer (spec 7.2)")


@case("4.4.1", "a hole is repaired after one round trip, without waiting for the timer", role="send", spec="7.2",
      next=FAST_REPAIR,
      should="resent seq 2 within 350 ms of its first copy, as soon as the ACKs for three later packets showed "
             "the hole")
def fast_repair(t):
    """On a path with a 200 ms round trip, the suite loses the first copy of seq 2. The ACKs for
    the packets after it show the hole. Once three later transmissions are acknowledged, seq 2
    counts as lost, and that's one round trip after it was sent. Its second copy must arrive
    within 350 ms of the first. The timer wouldn't fire before 600 ms."""
    data = pattern(24_000, seed=3)
    testee, peer = windowed_sender(t, data, delay=0.2)
    dropped = lose_first_copy(peer, [2])
    get_stream(t, testee, peer, data, 6.0, idle=3.0, incomplete=FAST_REPAIR)
    second = next(pkt for pkt in peer.data if pkt.seq == 2 and pkt is not dropped[0])
    gap = (second.at - dropped[0].at) * 1000
    t.check(gap <= 350, f"seq=2 was resent {gap:.0f} ms after its first copy, expected about 200 ms")
    expect_resent(t, peer, [2], "only the packet the ACKs show as missing is resent; packets the bitmap covers "
                                "are done (spec 5, 7.2)")


@case("4.4.2", "two packets overtaking another is not a loss", role="send", spec="7.2",
      next="two later packets are not enough: a packet is lost only once the acknowledged txn is at least 3 ahead "
           "of its own, or it has been outstanding for more than 9/8 of the round trip plus 1 ms (spec 7.2)",
      should="sent no packet twice when seq 2 arrived after the two packets that followed it")
def reordering_tolerated(t):
    """On the same path, seq 2 isn't lost, just late: the suite counts it as received only after
    the next two packets. Its ACKs first show a hole at seq 2 below two later packets, and 10 ms
    later an ACK shows it filled; meanwhile the suite holds back its ACKs. Two later
    transmissions are not enough to call a packet lost, and 10 ms is well within 9/8 of the
    round trip, so nothing may be sent twice."""
    data = pattern(24_000, seed=4)
    testee, peer = windowed_sender(t, data, delay=0.2)
    late = []
    after = [0]
    holding = [False]

    def accept(pkt):
        if pkt.seq == 2 and not late:
            late.append(pkt)
            t.log("the suite holds seq=2 back until two more packets have arrived")
            return False
        return True

    def release():
        holding[0] = False
        peer.keep(late[0])
        peer.send_ack()

    def kept():
        if holding[0]:
            return
        if late and after[0] < 2:
            after[0] += 1
            peer.send_ack()
            if after[0] == 2:
                holding[0] = True
                peer.schedule(time.monotonic() + 0.01, release)
            return
        peer.send_ack()

    peer.accept = accept
    peer.on_kept = kept
    get_stream(t, testee, peer, data, 6.0, idle=3.0)
    expect_resent(t, peer, [], None)   # None: the case's own next: applies


# --- 4.5 sender: loss detected by timeout ------------------------------------

@case("4.5.1", "a lost tail is repaired by the timer", role="send", spec="7.3",
      next="no ACK can show the loss of the last packets, so the timer has to: when nothing new has been "
           "acknowledged for the timeout, resend every packet in flight that has waited longer than that "
           "(spec 7.3)",
      should="resent the lost packets at the end of the stream once the timeout passed, completing it within 3 s")
def tail_loss(t):
    """The suite loses the first copy of the last packets of a 6000-byte stream, everything from
    seq 4 on. Nothing is sent after them, so no ACK can ever show the loss. The timer has to
    catch it: the stream must be complete within 3 s."""
    data = pattern(6000)
    testee, peer = windowed_sender(t, data)
    seen = set()

    def accept(pkt):
        first = pkt.seq not in seen
        seen.add(pkt.seq)
        return pkt.seq < 4 or not first

    peer.accept = accept
    get_stream(t, testee, peer, data, 3.0, idle=3.0,
               incomplete="no ACK can show the loss of the last packets, so the timer has to: when nothing new "
                          "has been acknowledged for the timeout, resend every packet in flight that has waited "
                          "longer than that (spec 7.3)")


BACKOFF = ("each time the timeout fires again without an ACK acknowledging anything new, it doubles, up to 64 "
           "times its base value (spec 7.3)")


@case("4.5.2", "the timeout doubles each time it fires", role="send", spec="7.3", next=BACKOFF,
      should="resent seq 0 first after 150 to 450 ms and then waited about twice as long before each further copy")
def rto_backoff(t):
    """The suite ACKs nothing and measures the gaps between copies of seq 0 over 2 s. The first
    gap must be between 150 and 450 ms (the reference uses 200), and each of the next two must be
    at least 1.6 times the one before."""
    testee, peer = windowed_sender(t, SHORT)
    peer.on_kept = None
    peer.pump(2.0)
    t.check_alive()
    copies = [pkt for pkt in peer.data if pkt.seq == 0]
    t.check(len(copies) >= 4, f"seq=0 arrived {len(copies)} times in 2 s without ACKs, expected at least 4",
            "keep resending a packet that no ACK covers, timeout after timeout: with 200 ms doubling each time, "
            "the copies come at 0, 200, 600, and 1400 ms (spec 7.3)")
    gaps = [(later.at - earlier.at) * 1000 for earlier, later in zip(copies, copies[1:])][:3]
    measured = ", ".join(f"{gap:.0f}" for gap in gaps)
    t.check(150 <= gaps[0] <= 450, f"the gaps were {measured} ms, and the first falls outside 150-450 ms",
            "on a short path the timeout is at its floor of 200 ms (spec 7.3)",
            "resent seq 0 the first time after 150 to 450 ms")
    for earlier, later in zip(gaps, gaps[1:]):
        t.check(later >= 1.6 * earlier, f"the gaps were {measured} ms, expected each to be about twice the one before")
