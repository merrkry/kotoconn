"""Real socket lifecycle checks, separate from measured traffic."""

import errno
import socket
import threading

from .environment import CLIENT, REMOTE

PORT = 9001
BANNER = b"server-first\n"
TRAILER = b"after-half-close\n"


class TcpEcho:
    def __init__(self):
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.sockets: list[socket.socket] = []
        self.acceptors: list[threading.Thread] = []
        self.handlers: list[threading.Thread] = []
        self.errors: list[str] = []
        self.forced = False
        for family, address in zip(
            (socket.AF_INET, socket.AF_INET6), REMOTE, strict=True
        ):
            tcp = socket.socket(family, socket.SOCK_STREAM)
            tcp.bind((address, PORT))
            tcp.listen()
            tcp.settimeout(0.2)
            self.sockets.append(tcp)
            thread = threading.Thread(target=self.accept, args=(tcp,), daemon=True)
            thread.start()
            self.acceptors.append(thread)

    def accept(self, listener: socket.socket):
        while not self.stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self.lock:
                forced = self.forced
                thread = threading.Thread(
                    target=self.stream, args=(conn, forced), daemon=True
                )
                thread.start()
                self.handlers.append(thread)

    def stream(self, conn: socket.socket, forced: bool):
        with conn:
            try:
                conn.settimeout(10)
                conn.sendall(BANNER)
                while data := conn.recv(65536):
                    conn.sendall(data)
                conn.sendall(TRAILER)
                conn.shutdown(socket.SHUT_WR)
            except (ConnectionError, TimeoutError) as error:
                if not forced:
                    with self.lock:
                        self.errors.append(str(error))
            except OSError as error:
                if not forced or error.errno not in (
                    errno.EPIPE,
                    errno.ECONNRESET,
                    errno.ENOTCONN,
                ):
                    with self.lock:
                        self.errors.append(str(error))

    def wait_handlers(self, timeout: float = 5.0):
        with self.lock:
            pending = list(self.handlers)
        for thread in pending:
            thread.join(timeout=timeout)
        with self.lock:
            self.handlers = [thread for thread in self.handlers if thread.is_alive()]
        assert all(not thread.is_alive() for thread in pending), (
            "echo handler did not finish"
        )

    def close(self):
        self.stop.set()
        for sock in self.sockets:
            sock.close()
        for thread in self.acceptors:
            thread.join(timeout=2)
        self.wait_handlers(timeout=2)
        assert all(not thread.is_alive() for thread in self.acceptors), (
            "echo acceptor did not stop"
        )
        with self.lock:
            assert not self.errors, self.errors


def client(family: int, kind: int):
    index = int(family == socket.AF_INET6)
    sock = socket.socket(family, kind)
    sock.settimeout(10)
    sock.bind((CLIENT[index], 0))
    sock.connect((REMOTE[index], PORT))
    return sock


def read_exact(sock: socket.socket, count: int):
    result = bytearray()
    while len(result) < count:
        data = sock.recv(count - len(result))
        if not data:
            raise EOFError(f"EOF at {len(result)} of {count} bytes")
        result.extend(data)
    return bytes(result)
