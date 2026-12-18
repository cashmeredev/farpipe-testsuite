"""Stage 7: rate control. SPEC.org section 12.

The suite puts a bottleneck link (fptest/link.py) between the testee and its own receiver and
watches what comes out of it. The testee is the sender, started without a rate: it has to find
one. The thresholds leave a wide margin around what the reference does.

The cases are small steps in order. First the transfer has to get through the link at all, then
a slow link must not be overrun and a faster one must be used, which together need a rate that
is measured rather than built in. Then the start, the queue, random loss, and a path that
changes, one at a time.
"""

from ..harness import Fail, next_step, same_bytes
from ..link import Link
from ..registry import case, group
from .s0_refresher import pattern
from .s2_stop_and_wait import SENDER_EXIT, as_server, expect_exit

GUIDE = "guide/7-rate-control"
BEEJ = "https://beej.us/guide/bgnet/html/"
BBR = "https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr"
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
BBR_OVERVIEW = ("BBR draft: Algorithm Overview", BBR + "#name-algorithm-overview")
BBR_DELIVERY_RATE = ("BBR draft: Delivery Rate Samples", BBR + "#name-delivery-rate-samples")
BBR_STARTUP = ("BBR draft: Startup", BBR + "#name-startup")
BBR_DRAIN = ("BBR draft: Drain", BBR + "#name-drain")
BBR_PROBE_BW = ("BBR draft: ProbeBW", BBR + "#name-probebw")
BBR_PROBE_RTT = ("BBR draft: ProbeRTT", BBR + "#name-probertt")
RFC9002 = ("RFC 9002 7: Congestion Control (the loss-based way, for contrast)",
           "https://www.rfc-editor.org/rfc/rfc9002.html#section-7")

group("7", "Rate control")
group("7.1", "Sender: pacing at what the link delivers", chapter=f"{GUIDE}/7.1-sender-pacing-at-the-delivery-rate.org",
      spec="7.1, 12", reading=[BBR_OVERVIEW, BBR_DELIVERY_RATE, POLL])
group("7.2", "Sender: a fast start without a full queue", chapter=f"{GUIDE}/7.2-sender-fast-start.org",
      spec="12", reading=[BBR_STARTUP, BBR_DRAIN])
group("7.3", "Sender: random loss isn't a signal", chapter=f"{GUIDE}/7.3-sender-random-loss.org",
      spec="7, 12", reading=[RFC9002])
group("7.4", "Sender: when the path changes", chapter=f"{GUIDE}/7.4-sender-path-changes.org",
      spec="7.1, 12", reading=[BBR_PROBE_BW, BBR_PROBE_RTT])

MBIT = 1_000_000

THROUGH_LINK = ("the link drops what doesn't fit into its queue; those packets count as lost and are resent "
                "until an ACK covers them, as in stage 4 (spec 7)")
MEASURE = ("the sender can't know how fast the link is, so it measures it: how many bytes the ACKs newly "
           "cover per unit of time is the delivery rate; pace at that rate, not at a built-in one, and go "
           "above it only briefly, to find out whether more fits (spec 12)")
FOLLOW = ("the rate has to grow when the link allows it: now and then send somewhat above the measured "
          "delivery rate, and when the ACKs then confirm more data per second, the measurement goes up "
          "(spec 12)")
FILL = ("pace at the highest delivery rate measured recently, not at an average, which always lags below "
        "it (spec 12)")
LONG_PATH = ("on a long round trip, more data has to be in flight to keep the link busy: about the rate "
             "times the shortest round trip, and some more while probing (spec 7.1, 12)")
FAST_START = ("at the start, raise the rate quickly, about doubling it every round trip, until the measured "
              "delivery rate stops growing (spec 12)")
STOP_SEARCH = ("stop raising the rate at the start once the measured delivery rate hasn't grown by a quarter "
               "for about three round trips (spec 12)")
NOT_ABOVE = ("once the rate is found, pace at it, not above it; go above it only now and then, for about one "
             "round trip (spec 12)")
DRAIN = ("the search at the start fills the link's queue; empty it again by sending below the measured rate "
         "for a while, until no more than the rate times the shortest round trip is in flight (spec 12)")
LOSS_NO_SIGNAL = ("a loss means \"send this packet again\" and nothing more: it doesn't lower the rate, because "
                  "on this link it says nothing about congestion (spec 12)")
PROBE_UP = ("keep probing: now and then, for about one round trip, send about a quarter above the measured "
            "rate; when the link carries more, the measurement grows (spec 12)")
FORGET = ("the measured rate has to forget old values: use the highest delivery rate of the last ten round "
          "trips or so, not of the whole connection (spec 12)")
REMEASURE_RTT = ("when the shortest round trip hasn't been seen again for about 10 s, measure it anew: keep only "
                 "a few packets in flight for a moment so the queue empties, and take the lowest round trip of "
                 "that moment (spec 7.1, 12)")


def through_link(t, size, rate, delay, timeout, seed=0, **link_options):
    """Start a transfer of `size` bytes through a bottleneck link. Returns everything involved."""
    data = pattern(size, seed=seed)
    testee, peer = as_server(t, data, delay=delay)
    link = Link(peer, rate, delay, **link_options)
    return data, testee, peer, link, timeout


def run(t, transfer, until=None):
    """Let the transfer run to completion, or until `until()` says to stop and look."""
    data, testee, peer, link, timeout = transfer
    goal = until or peer.stream_done
    peer.pump(timeout - link.elapsed(), lambda: goal() or not testee.alive())
    peer.check_problems()
    if not goal():
        t.check_alive()
        raise Fail(f"the transfer isn't through after {timeout:.0f} s: {peer.progress()}, "
                   f"{len(link.dropped)} of {link.arrived} packets dropped by the link", THROUGH_LINK,
                   "kept sending and resending until the whole stream had come through the link")
    if until is None:
        with next_step("the payloads, put together in seq order, are exactly the bytes from stdin (spec 5)",
                       "sent exactly the bytes from stdin, each one once, in seq order"):
            same_bytes(t, peer.stream(), data, what="the stream")
    return link


def run_for(t, transfer, seconds):
    """Let the transfer run until `seconds` after the link opened."""
    link = transfer[3]
    return run(t, transfer, lambda: link.elapsed() >= seconds)


def report(t, link, start, end, rate):
    got = link.goodput(start, end)
    waits = link.waits(start, end)
    median = waits[len(waits) // 2] * 1000 if waits else 0.0
    t.log(f"{start:.1f}-{end:.1f} s: {got / MBIT:.2f} Mbit/s through a {rate / MBIT:.0f} Mbit/s link "
          f"({100 * got / rate:.0f}%), median wait in the queue {median:.0f} ms, "
          f"{link.drops(start, end)} packets dropped")
    return got, median


def drop_share(link, start, end):
    """The share of the packets reaching the link between two moments that it dropped."""
    dropped = link.drops(start, end)
    through = len(link.waits(start, end))
    return dropped / max(dropped + through, 1)


# --- 7.1 sender: pacing at what the link delivers ----------------------------

@case("7.1.1", "a transfer gets through a bottleneck link", role="send", spec="7, 12", next=THROUGH_LINK,
      should="sent the 500 kB through a 4 Mbit/s link with a 40 ms round trip within 15 s, and exited with status 0")
def gets_through(t):
    """The link carries 4 Mbit/s, has a 40 ms round trip and room for 100 ms of queue. What
    doesn't fit into the queue is dropped. The testee has 500 kB to send. How fast doesn't
    matter yet: the stream must come through intact within 15 s and the testee must exit with
    status 0. A sender from stage 5 passes this as it is."""
    transfer = through_link(t, 500_000, 4 * MBIT, 0.04, timeout=15.0, seed=10)
    link = run(t, transfer)
    report(t, link, 0.0, link.elapsed(), 4 * MBIT)
    expect_exit(t, transfer[1], transfer[2], running=SENDER_EXIT)


@case("7.1.2", "a 1 Mbit/s link isn't overrun", role="send", spec="12", next=MEASURE,
      should="sent no faster than the 1 Mbit/s link could carry, so that from second 2 to 5 it dropped at most 1% of the packets")
def slow_link_not_overrun(t):
    """The link carries 1 Mbit/s, has a 100 ms round trip and room for 100 ms of queue. Nobody
    tells the testee any of that. Between second 2 and second 5, the link may drop at most 1% of
    the packets that reach it. A sender that sends as fast as the limit lets it, or at a
    built-in rate that is too high for this link, fails here. How much comes through doesn't
    matter yet."""
    transfer = through_link(t, 800_000, 1 * MBIT, 0.1, timeout=12.0, seed=11)
    link = run_for(t, transfer, 5.0)
    report(t, link, 2.0, 5.0, 1 * MBIT)
    share = drop_share(link, 2.0, 5.0)
    t.check(share <= 0.01, f"between second 2 and 5 the 1 Mbit/s link dropped {100 * share:.1f}% of the "
                           f"testee's packets, expected 1% at most")


@case("7.1.3", "a 4 Mbit/s link is at least half used", role="send", spec="12", next=FOLLOW,
      should="sent fast enough that at least 2 Mbit/s came through the 4 Mbit/s link between second 2 and 5")
def half_used(t):
    """Back on the 4 Mbit/s link with a 40 ms round trip, and still nobody tells the testee.
    Between second 2 and second 5 at least half of the link's rate must come out the other end.
    Together with the case before, a built-in rate can't pass: the rate has to come from what
    the testee measures."""
    transfer = through_link(t, 3_000_000, 4 * MBIT, 0.04, timeout=12.0, seed=12)
    link = run_for(t, transfer, 5.0)
    got, _ = report(t, link, 2.0, 5.0, 4 * MBIT)
    t.check(got >= 0.5 * 4 * MBIT, f"{got / MBIT:.2f} Mbit/s came through a 4 Mbit/s link between second 2 and 5, expected at least 2.0")


@case("7.1.4", "a 4 Mbit/s link gets used", role="send", spec="12", next=FILL,
      should="sent fast enough that at least 3.2 Mbit/s came through the 4 Mbit/s link between second 2 and 5")
def finds_4(t):
    """The same link. The testee has 3 MB to send, which takes 6 s at full speed. Between second
    2 and second 5 at least 80% of the link's rate must come out the other end."""
    transfer = through_link(t, 3_000_000, 4 * MBIT, 0.04, timeout=12.0)
    link = run_for(t, transfer, 5.0)
    got, _ = report(t, link, 2.0, 5.0, 4 * MBIT)
    t.check(got >= 0.8 * 4 * MBIT, f"{got / MBIT:.2f} Mbit/s came through a 4 Mbit/s link between second 2 and 5, expected at least 3.2")


@case("7.1.5", "so does a 1 Mbit/s link with a 100 ms round trip", role="send", spec="7.1, 12", next=LONG_PATH,
      should="sent fast enough that at least 0.8 Mbit/s came through the 1 Mbit/s link between second 2 and 5")
def finds_1(t):
    """The slower and longer path of 7.1.2: 1 Mbit/s, 100 ms round trip. Between second 2 and
    second 5 at least 80% of the link's rate must come through. A sender that's tuned to one
    path fails here or in the case before."""
    transfer = through_link(t, 800_000, 1 * MBIT, 0.1, timeout=12.0, seed=1)
    link = run_for(t, transfer, 5.0)
    got, _ = report(t, link, 2.0, 5.0, 1 * MBIT)
    t.check(got >= 0.8 * 1 * MBIT, f"{got / MBIT:.2f} Mbit/s came through a 1 Mbit/s link between second 2 and 5, expected at least 0.8")


# --- 7.2 sender: a fast start without a full queue ---------------------------

@case("7.2.1", "the rate is found within the first second", role="send", spec="12", next=FAST_START,
      should="raised its rate quickly enough that at least 250 kB came through the 4 Mbit/s link in the first second")
def fast_start(t):
    """On the 4 Mbit/s link the testee has to get up to speed quickly. In the first second, 500 kB
    could get through. At least 250 kB must."""
    transfer = through_link(t, 3_000_000, 4 * MBIT, 0.04, timeout=12.0, seed=2)
    link = run_for(t, transfer, 1.0)
    through = link.goodput(0.0, 1.0) / 8
    t.log(f"{through / 1000:.0f} kB came through in the first second")
    t.check(through >= 250_000, f"{through / 1000:.0f} kB came through in the first second, expected at least 250")


@case("7.2.2", "the link's queue doesn't keep overflowing", role="send", spec="12",
      should="overshot only briefly at the start: over the whole 3 MB the link dropped at most 12% of the packets, and after the first second at most 1%")
def few_drops(t):
    """Sending faster than the link drains fills its queue, and what doesn't fit is dropped. While
    the testee is still looking for the rate, some of that is fine. Over a whole 3 MB transfer on
    the 4 Mbit/s link, the link may drop at most 12% of what the testee sends, and after the first
    second at most 1%."""
    transfer = through_link(t, 3_000_000, 4 * MBIT, 0.04, timeout=12.0, seed=3)
    link = run(t, transfer)
    share = len(link.dropped) / link.arrived
    late = link.drops(1.0, link.elapsed())
    late_share = drop_share(link, 1.0, link.elapsed())
    t.log(f"the link dropped {len(link.dropped)} of {link.arrived} packets ({100 * share:.1f}%), "
          f"{late} of them after the first second ({100 * late_share:.1f}%)")
    t.check(share <= 0.12, f"the link dropped {100 * share:.1f}% of the testee's packets, expected 12% at most",
            STOP_SEARCH)
    t.check(late_share <= 0.01, f"after the first second the link still dropped {100 * late_share:.1f}% of the packets, expected 1% at most",
            NOT_ABOVE)


@case("7.2.3", "no standing queue", role="send", spec="12", next=DRAIN,
      should="kept the link's queue short: between second 2 and 5, half of the packets waited 30 ms or less in it")
def no_standing_queue(t):
    """A sender can fill the link without filling its queue. Between second 2 and second 5 of the
    same transfer, half of the packets must have waited 30 ms or less in a queue that holds
    100 ms. A sender that pushes until packets drop keeps it full."""
    transfer = through_link(t, 3_000_000, 4 * MBIT, 0.04, timeout=12.0, seed=4)
    link = run_for(t, transfer, 5.0)
    _, median = report(t, link, 2.0, 5.0, 4 * MBIT)
    t.check(median <= 30, f"the median wait in the link's queue was {median:.0f} ms, expected 30 ms at most")


# --- 7.3 sender: random loss isn't a signal ----------------------------------

@case("7.3.1", "2% random loss costs about 2%", role="send", spec="12", next=LOSS_NO_SIGNAL,
      should="kept its rate while 2% of the packets were lost at random, so that at least 3 Mbit/s came through between second 2 and 5")
def random_loss_2(t):
    """The 4 Mbit/s link now loses 2% of all packets at random, the way a radio link does. That
    says nothing about congestion. Between second 2 and second 5 at least 75% of the link's rate
    must still come through. A sender that backs off on every loss ends up far below that."""
    transfer = through_link(t, 3_000_000, 4 * MBIT, 0.04, timeout=14.0, seed=5, loss=0.02)
    link = run_for(t, transfer, 5.0)
    got, _ = report(t, link, 2.0, 5.0, 4 * MBIT)
    t.check(got >= 0.75 * 4 * MBIT, f"{got / MBIT:.2f} Mbit/s came through with 2% random loss, expected at least 3.0")


@case("7.3.2", "10% random loss costs little more than 10%", role="send", spec="12", next=LOSS_NO_SIGNAL,
      should="kept its rate while 10% of the packets were lost at random, so that at least 2.6 Mbit/s came through between second 2 and 5")
def random_loss_10(t):
    """The same link with 10% random loss. Between second 2 and second 5 at least 65% of the
    link's rate must come through."""
    transfer = through_link(t, 3_000_000, 4 * MBIT, 0.04, timeout=16.0, seed=6, loss=0.10)
    link = run_for(t, transfer, 5.0)
    got, _ = report(t, link, 2.0, 5.0, 4 * MBIT)
    t.check(got >= 0.65 * 4 * MBIT, f"{got / MBIT:.2f} Mbit/s came through with 10% random loss, expected at least 2.6")


# --- 7.4 sender: when the path changes ---------------------------------------

@case("7.4.1", "more bandwidth is found", role="send", spec="12", slow=True, next=PROBE_UP,
      should="probed above its measured rate now and then, so that 3 s after the link went from 2 to 6 Mbit/s at least 4.5 Mbit/s came through")
def bandwidth_up(t):
    """The link starts at 2 Mbit/s and jumps to 6 Mbit/s after 3 s. The testee has to keep
    probing for more than it currently gets. Between second 6 and second 8 at least 75% of the
    new rate must come through."""
    transfer = through_link(t, 6_000_000, 2 * MBIT, 0.04, timeout=14.0, seed=7)
    link = run_for(t, transfer, 3.0)
    link.set(rate=6 * MBIT)
    t.log("the link now carries 6 Mbit/s")
    run_for(t, transfer, 8.0)
    got, _ = report(t, link, 6.0, 8.0, 6 * MBIT)
    t.check(got >= 0.75 * 6 * MBIT, f"{got / MBIT:.2f} Mbit/s came through 3 s after the link went from 2 to 6 Mbit/s, expected at least 4.5")


@case("7.4.2", "less bandwidth is noticed", role="send", spec="12", slow=True, next=FORGET,
      should="lowered its rate after the link went from 6 to 2 Mbit/s, so that 3 s later at least 1.5 Mbit/s came through and at most 3% of the packets were dropped")
def bandwidth_down(t):
    """The link starts at 6 Mbit/s and drops to 2 Mbit/s after 3 s. For a moment the testee
    overruns it, that can't be helped. Between second 6 and second 8 it must have settled: at
    least 75% of the new rate comes through, and the link drops at most 3% of the packets that
    arrive in that time."""
    transfer = through_link(t, 5_000_000, 6 * MBIT, 0.04, timeout=14.0, seed=8)
    link = run_for(t, transfer, 3.0)
    link.set(rate=2 * MBIT)
    t.log("the link now carries 2 Mbit/s")
    run_for(t, transfer, 8.0)
    got, _ = report(t, link, 6.0, 8.0, 2 * MBIT)
    t.check(got >= 0.75 * 2 * MBIT, f"{got / MBIT:.2f} Mbit/s came through 3 s after the link went from 6 to 2 Mbit/s, expected at least 1.5")
    share = drop_share(link, 6.0, 8.0)
    t.check(share <= 0.03, f"3 s after the link slowed down it still dropped {100 * share:.1f}% of the packets, expected 3% at most")


@case("7.4.3", "a longer route is noticed", role="send", spec="7.1, 12", slow=True, next=REMEASURE_RTT,
      should="measured the round trip anew after it grew from 40 to 160 ms, so that 24 s later at least 3 Mbit/s came through the 4 Mbit/s link")
def longer_route(t):
    """On the 4 Mbit/s link the round trip goes from 40 ms to 160 ms after 3 s, as if the route
    had changed. A sender that sizes how much it keeps in flight from the shortest round trip it
    has ever seen now keeps too little in flight, and its rate collapses. The way out is to
    measure the round trip again once the old value hasn't been confirmed for a while, and then
    to probe back up. The reference needs about 22 s for that. Between second 27 and second 31
    at least 75% of the link's rate must come through. A sender that never measures again stays
    slow for good."""
    transfer = through_link(t, 20_000_000, 4 * MBIT, 0.04, timeout=40.0, seed=9, buffer=0.2)
    link = run_for(t, transfer, 3.0)
    link.set(delay=0.16)
    t.log("the round trip is now 160 ms")
    run_for(t, transfer, 31.0)
    for start in range(3, 27, 6):
        report(t, link, start, start + 6, 4 * MBIT)
    got, _ = report(t, link, 27.0, 31.0, 4 * MBIT)
    t.check(got >= 0.75 * 4 * MBIT, f"{got / MBIT:.2f} Mbit/s came through 24 s after the round trip grew to 160 ms, expected at least 3.0")
