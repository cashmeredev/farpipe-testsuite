"""What a case has to work with: testee processes, sockets with a wire log, and checks."""

import contextlib
import resource
import select
import signal
import socket
import subprocess
import tempfile
import time

from . import wire

HOST = "127.0.0.1"
MAX_OPEN_FILES = 256          # applied to every testee so a descriptor leak shows up fast
MAX_OUTPUT_BYTES = 1 << 30    # what a testee may write to stdout or stderr
MAX_LOG_LINES = 5000          # lines of wire log kept per case
MAX_DATAGRAMS = 1_000_000     # datagrams the suite takes in per case
# A send to a TCP peer that has closed raises SIGPIPE unless this flag is given (or the signal is
# ignored, which fpt does as well). Either way the send fails with BrokenPipeError instead.
NO_SIGNAL = getattr(socket, "MSG_NOSIGNAL", 0)


def _limiter(memory_mb):
    """Resource limits for a testee, applied in the child right before it starts."""
    def apply():
        def lower(which, value):
            _, hard = resource.getrlimit(which)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(which, (value, hard))
        lower(resource.RLIMIT_NOFILE, MAX_OPEN_FILES)
        lower(resource.RLIMIT_FSIZE, MAX_OUTPUT_BYTES)
        if memory_mb:
            lower(resource.RLIMIT_AS, memory_mb << 20)
    return apply


class Fail(Exception):
    """The testee did not behave as the case expects.

    `next` is the smallest missing behaviour, in protocol terms ("next: ..."). `should` completes
    the sentence "Your program should have: ..." from the point of view of the program under test.
    Both are optional; the case's defaults fill in what a Fail doesn't carry.
    """

    def __init__(self, message, next=None, should=None):
        super().__init__(message)
        self.next = next
        self.should = should


@contextlib.contextmanager
def next_step(next=None, should=None):
    """Attach a "next:" hint and a "should have" sentence to any Fail raised inside the block
    that doesn't carry its own yet. Blocks nest: the innermost one wins."""
    try:
        yield
    except Fail as failure:
        if failure.next is None:
            failure.next = next
        if failure.should is None:
            failure.should = should
        raise


class Skip(Exception):
    """The case cannot run, for example because its testee role is not configured."""


def free_port(kind):
    """A port number that's free right now."""
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def _proc_net_has(port, files, listening_only=False):
    """Look for a bound local port in /proc/net (Linux). None if /proc isn't available."""
    found_file = False
    for name in files:
        try:
            with open(f"/proc/net/{name}") as table:
                lines = table.readlines()[1:]
        except OSError:
            continue
        found_file = True
        for line in lines:
            fields = line.split()
            if len(fields) < 4:
                continue
            if listening_only and fields[3] != "0A":
                continue
            if int(fields[1].rsplit(":", 1)[1], 16) == port:
                return True
    return False if found_file else None


class Testee:
    """One started testee program."""

    def __init__(self, role, argv, cwd, stdin_data, memory_mb=0):
        self.role = role
        self.argv = argv
        self.stopped = False  # True once the suite itself has stopped the process
        self._stdout = tempfile.TemporaryFile()
        self._stderr = tempfile.TemporaryFile()
        stdin = subprocess.DEVNULL
        if stdin_data is not None:
            # A file instead of a pipe: any size works and end of file comes for free.
            stdin = tempfile.TemporaryFile()
            stdin.write(stdin_data)
            stdin.seek(0)
        try:
            self.proc = subprocess.Popen(
                argv,
                cwd=cwd,
                stdin=stdin,
                stdout=self._stdout,
                stderr=self._stderr,
                preexec_fn=_limiter(memory_mb),
            )
        except OSError as error:
            raise Fail(f"couldn't start testee {role!r} ({' '.join(argv)}): {error}") from None

    def alive(self):
        return self.proc.poll() is None

    def wait(self, timeout):
        """Exit status, or None if the testee is still running after `timeout` seconds."""
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return None

    def stop(self):
        if self.alive():
            self.stopped = True
            self.proc.terminate()
            try:
                self.proc.wait(1)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def output(self, stream, limit=256 << 20):
        stream.seek(0)
        return stream.read(limit)

    def stdout(self):
        return self.output(self._stdout)

    def stderr(self):
        return self.output(self._stderr)

    def describe_exit(self):
        status = self.proc.poll()
        if status is None:
            return "is still running"
        if status < 0:
            try:
                name = signal.Signals(-status).name
            except ValueError:
                name = f"signal {-status}"
            return f"was killed by {name}"
        return f"exited with status {status}"


class Endpoint:
    """One of the suite's UDP sockets. Everything in or out goes into the wire log."""

    def __init__(self, ctx, port=0, peer=None):
        self.ctx = ctx
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.sock.bind((HOST, port))
        self.port = self.sock.getsockname()[1]
        self.peer = peer  # where send() goes; if None, learned from the first datagram
        self.name = f":{self.port}"

    def close(self):
        self.sock.close()

    def send(self, raw, to=None):
        to = to or self.peer
        if to is None:
            raise RuntimeError("endpoint has no peer yet")
        self.ctx.wire("TX", self.name, raw)
        self.sock.sendto(raw, to)

    def recv(self, timeout):
        """(raw, addr), or None after `timeout` seconds of silence."""
        ready, _, _ = select.select([self.sock], [], [], max(timeout, 0))
        if not ready:
            return None
        try:
            raw, addr = self.sock.recvfrom(65536)
        except ConnectionError:
            return None
        if self.peer is None:
            self.peer = addr
        self.ctx.account(len(raw))
        self.ctx.wire("RX", self.name, raw)
        return raw, addr

    def packets(self, duration):
        """Every well-formed packet that arrives within `duration` seconds, with its arrival time."""
        found = []
        deadline = time.monotonic() + duration
        while True:
            got = self.recv(deadline - time.monotonic())
            if got is None:
                return found
            pkt = wire.parse(got[0])
            if pkt is not None:
                pkt.at = time.monotonic()
                pkt.addr = got[1]
                found.append(pkt)

    def expect(self, ptype, timeout, what=None):
        """Wait for the next packet of this type. Other packets are logged and skipped."""
        what = what or wire.TYPE_NAMES[ptype]
        seen = []
        deadline = time.monotonic() + timeout
        while True:
            got = self.recv(deadline - time.monotonic())
            if got is None:
                break
            pkt = wire.parse(got[0])
            if pkt is not None and pkt.type == ptype:
                pkt.at = time.monotonic()
                pkt.addr = got[1]
                return pkt
            seen.append(wire.describe(got[0]))
        self.ctx.check_alive()
        other = f", only saw: {'; '.join(seen[:4])}" if seen else ""
        raise Fail(f"no {what} within {timeout * 1000:.0f} ms{other}")

    def expect_none(self, ptype, duration, why):
        """Fail if a packet of this type shows up within `duration` seconds."""
        for pkt in self.packets(duration):
            if pkt.type == ptype:
                raise Fail(f"got a {pkt.type_name}, {why}")


class Context:
    """Handed to every case."""

    def __init__(self, config):
        self.config = config
        self.start = time.monotonic()
        self.log_lines = []
        self.log_dropped = 0
        self.received_bytes = 0
        self.received_datagrams = 0
        self.testees = []
        self._cleanup = []

    # --- logging -----------------------------------------------------------

    # The log is written from the testee's point of view: what the suite sends is what the
    # testee received, and the other way round.
    LABELS = {"TX": "you received", "RX": "you sent", "..": ""}

    def _stamp(self):
        return f"{(time.monotonic() - self.start) * 1000:8.1f} ms"

    def _add(self, line):
        if len(self.log_lines) < MAX_LOG_LINES:
            self.log_lines.append(line)
        else:
            self.log_dropped += 1

    def _line(self, direction, text):
        self._add(f"{self._stamp()}  {self.LABELS.get(direction, direction):<12}  {text}")

    def log(self, text):
        """A note in the log that isn't a packet, for example what the suite does next."""
        self._line("..", f"({text})")

    def wire(self, direction, name, raw):
        """A packet. direction is "TX" (the suite sent it, the testee received it) or "RX"."""
        if len(self.log_lines) < MAX_LOG_LINES:
            self._line(direction, wire.describe(raw))
        else:
            self.log_dropped += 1

    def io(self, direction, text):
        """A line of TCP traffic or a note, with the same direction labels as wire()."""
        self._line(direction, text)

    def account(self, size, datagram=True):
        """Count what the testee sends. Past the limits the case fails instead of the suite
        eating all memory."""
        self.received_bytes += size
        self.received_datagrams += datagram
        limit = self.config.max_received_mb << 20
        if self.received_bytes > limit:
            raise Fail(f"the testee sent more than {self.config.max_received_mb} MB in this case, far more "
                       f"than any case needs, so the suite stopped listening")
        if self.received_datagrams > MAX_DATAGRAMS:
            raise Fail(f"the testee sent more than {MAX_DATAGRAMS:,} datagrams in this case, "
                       f"far more than any case needs, so the suite stopped listening")

    # --- testee ------------------------------------------------------------

    def start_testee(self, role, stdin_data=None, **values):
        template = self.config.testee.get(role)
        if not template:
            raise Skip(f"testee role {role!r} isn't configured")
        argv = [part.format(host=HOST, **values) for part in template]
        self.log(f"starting testee: {' '.join(argv)}")
        testee = Testee(role, argv, self.config.cwd, stdin_data, self.config.testee_memory_mb)
        self.testees.append(testee)
        return testee

    def check_alive(self):
        for testee in self.testees:
            status = testee.proc.poll()
            if status is not None and status != 0:
                raise Fail(f"testee {testee.role!r} {testee.describe_exit()}",
                           "the program stopped while the case still needed it; what it printed to stderr "
                           "is shown below the log")

    def wait_bound(self, testee, port, kind):
        """Block until the testee has bound the port."""
        if kind == socket.SOCK_STREAM:
            files, listening = ("tcp", "tcp6"), True
        else:
            files, listening = ("udp", "udp6"), False
        deadline = time.monotonic() + self.config.startup_timeout
        while time.monotonic() < deadline:
            if not testee.alive():
                raise Fail(f"testee {testee.role!r} {testee.describe_exit()} before it bound port {port}")
            bound = _proc_net_has(port, files, listening)
            if bound is None:
                # No /proc/net, so the best we can do is give the testee a moment.
                time.sleep(self.config.startup_delay)
                return
            if bound:
                return
            time.sleep(0.005)
        raise Fail(f"testee {testee.role!r} never bound port {port} (waited {self.config.startup_timeout:.0f} s)")

    def start_server(self, role, kind):
        """Start a testee that listens on a port. Returns (testee, port)."""
        port = free_port(kind)
        testee = self.start_testee(role, port=port)
        self.wait_bound(testee, port, kind)
        return testee, port

    # --- sockets -----------------------------------------------------------

    def endpoint(self, port=0, peer=None):
        endpoint = Endpoint(self, port, peer)
        self._cleanup.append(endpoint.close)
        return endpoint

    def tcp_connect(self, port, timeout=2.0):
        try:
            sock = socket.create_connection((HOST, port), timeout)
        except OSError as error:
            self.check_alive()
            raise Fail(f"couldn't connect to TCP port {port}: {error}") from None
        self._cleanup.append(sock.close)
        self.log(f"the suite connected over TCP from port {sock.getsockname()[1]}")
        return sock

    # --- checks ------------------------------------------------------------

    def check(self, condition, message, next=None, should=None):
        """Fail with `message` unless `condition` holds. See Fail for `next` and `should`."""
        if not condition:
            raise Fail(message, next, should)

    def finish(self):
        if self.log_dropped:
            self.log_lines.append(f"... {self.log_dropped} more log lines not kept")
        for close in self._cleanup:
            try:
                close()
            except OSError:
                pass
        crashed = None
        for testee in self.testees:
            status = testee.proc.poll()
            if status is not None and status < 0 and not testee.stopped:
                crashed = (testee.role, testee.describe_exit())
            testee.stop()
        return crashed

    def testee_stderr(self):
        chunks = []
        for testee in self.testees:
            text = testee.stderr().decode("utf-8", "replace").strip()
            if text:
                chunks.append(text[-4000:])
        return "\n".join(chunks)


def tcp_exchange(ctx, sock, payload, timeout=5.0, close_write=False, expect_eof=False):
    """Send `payload` and read the echo at the same time, the way a careful client would.

    Returns the bytes that came back. With expect_eof it reads until the peer closes.
    """
    sock.setblocking(False)
    view = memoryview(payload)
    sent = 0
    received = bytearray()
    eof = False
    write_closed = False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if sent == len(payload) and close_write and not write_closed:
            sock.shutdown(socket.SHUT_WR)
            write_closed = True
            ctx.io("TX", "end of stream (shutdown of the write side)")
        if sent == len(payload) and not expect_eof and len(received) >= len(payload):
            break
        if eof:
            break
        want_write = [sock] if sent < len(payload) else []
        readable, writable, _ = select.select([sock], want_write, [], 0.05)
        if writable:
            try:
                sent += sock.send(view[sent:sent + 65536], NO_SIGNAL)
            except BlockingIOError:
                pass
            except ConnectionError as error:
                ctx.log(f"the suite's send failed: {error}")
                break
        if readable:
            try:
                chunk = sock.recv(65536)
            except BlockingIOError:
                continue
            except ConnectionError as error:
                ctx.log(f"the suite's recv failed: {error}")
                break
            if not chunk:
                eof = True
            received += chunk
            ctx.account(len(chunk), datagram=False)
            if len(received) > sent:  # an echo can't be longer than what went out
                ctx.io("RX", f"{len(received)} bytes, although you had received only {sent}")
                raise Fail(f"{len(received)} bytes came back, but the suite had sent only {sent}")
    ctx.io("TX", f"{sent} of {len(payload)} bytes")
    ctx.io("RX", f"{len(received)} bytes{', then end of stream' if eof else ''}")
    return bytes(received), eof


def tcp_read(ctx, sock, count, timeout):
    """Read until `count` bytes have arrived, the peer closes, or `timeout` seconds pass."""
    sock.setblocking(False)
    received = bytearray()
    deadline = time.monotonic() + timeout
    while len(received) < count and time.monotonic() < deadline:
        readable, _, _ = select.select([sock], [], [], 0.05)
        if not readable:
            continue
        try:
            chunk = sock.recv(65536)
        except BlockingIOError:
            continue
        except ConnectionError as error:
            ctx.log(f"the suite's recv failed: {error}")
            break
        if not chunk:
            break
        received += chunk
        ctx.account(len(chunk), datagram=False)
    ctx.io("RX", f"{len(received)} bytes")
    return bytes(received)


def same_bytes(ctx, got, want, what="echo"):
    """Compare two byte strings and report where they differ."""
    if got == want:
        return
    if not got and want:
        if what.startswith("echo"):
            raise Fail(f"nothing came back, expected {len(want)} bytes ({what})")
        raise Fail(f"{what} is empty, expected {len(want)} bytes")
    if len(got) > len(want) and got.startswith(want):
        raise Fail(f"{what}: the expected {len(want)} bytes came back, followed by {len(got) - len(want)} bytes too many")
    if len(got) != len(want):
        detail = ("the bytes that arrived are correct, but the rest is missing" if want.startswith(got)
                  else "and the bytes that arrived don't match either")
        raise Fail(f"{what} is {len(got)} bytes, expected {len(want)} ({detail})")
    first = next(index for index in range(len(want)) if got[index] != want[index])
    raise Fail(f"{what} doesn't match what was sent, starting at byte {first}")
