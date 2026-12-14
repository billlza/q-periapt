"""Bounded loopback byte bridge to the actual native witness test provider."""
# SPDX-License-Identifier: Apache-2.0 OR MIT
import hashlib
import socket
import threading
import time

from qperiapt_continuity_reference.wire import require


class Bridge:
    def __init__(self, native, output):
        self.native, self.output = native, output
        self.lock = threading.Lock(); self.guard = threading.Lock()
        self.stop = threading.Event(); self.failure = None
        self.fault = None; self.records = []; self.index = 0
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0)); self.listener.listen(4); self.listener.settimeout(0.2)
        self.address = self.listener.getsockname()
        self.thread = threading.Thread(target=self._run, name="independent-witness-byte-bridge")
        self.thread.start()

    def call(self, name, command, wire=b"", expected=None, status=1):
        with self.lock:
            return self.native.command(name, command, wire, status, expected)

    def arm(self, mode, kind):
        require(mode in ("before", "after", "corrupt"), "fixture fault mode")
        with self.guard:
            require(self.fault is None, "previous witness fault not reached")
            self.fault = (mode, kind)

    def _serve(self, stream):
        started = time.monotonic(); deadline = started + 10
        name = "witness-attempt-" + str(self.index); self.index += 1
        row = {"case": name, "elapsed_ms": {}}
        self.records.append(row)
        phase = 'read'
        def elapsed():
            return round((time.monotonic() - started) * 1000, 3)
        def mark(completed):
            row['elapsed_ms'][completed] = elapsed()
        def read(size):
            result = bytearray()
            while len(result) < size:
                stream.settimeout(max(0.001, deadline - time.monotonic()))
                require(time.monotonic() < deadline, "bridge deadline")
                part = stream.recv(size - len(result)); require(bool(part), "truncated bridge request")
                result.extend(part)
            return bytes(result)
        try:
            require(int.from_bytes(read(4), "big") == 3674, "bridge request length")
            wire = read(3674); kind = wire[204]; mark('read')
            with self.guard:
                fault = self.fault[0] if self.fault is not None and self.fault[1] == kind else None
                if fault is not None:
                    self.fault = None
            row.update(kind=kind, fault=fault, command_id=wire[140:172].hex(),
                       challenge=wire[172:204].hex(), request_sha256=hashlib.sha256(wire).hexdigest())
            phase = 'request-retained'
            (self.output / (name + ".request")).write_bytes(wire); mark('request-retained')
            if fault == "before":
                row['delivery'] = 'not_dispatched_by_fixture'
                return
            phase = 'native-dispatch'
            with self.lock:
                mark('native-dispatch'); phase = 'native-complete'
                result = self.native.exchange_record(name, 31, wire)
                mark('native-complete')
            row['native_status'] = result[0]
            if result[0] == 2:
                row['delivery'] = 'native_rejected_no_signed_reply'; row['error'] = result[1:].decode()
                row['phase'] = phase
                return
            require(result[0] == 1 and len(result) == 3660, "native witness reply shape")
            reply = result[1:]; row['signed_reply_sha256'] = hashlib.sha256(reply).hexdigest()
            phase = 'reply-retained'
            (self.output / (name + ".reply")).write_bytes(reply); mark('reply-retained')
            if fault == "after":
                row['delivery'] = 'signed_reply_withheld_by_fixture'
                return
            if fault == "corrupt":
                reply = reply[:-1] + bytes([reply[-1] ^ 1])
            row['transport_reply_sha256'] = hashlib.sha256(reply).hexdigest()
            phase = 'send-complete'
            stream.settimeout(max(0.001, deadline - time.monotonic()))
            stream.sendall(len(reply).to_bytes(4, "big") + reply)
            row['delivery'] = 'corrupted_by_fixture' if fault else 'sent'
            mark('send-complete')
        except BaseException as error:
            try:
                row.update(phase=phase, error_type=type(error).__name__)
                try:
                    row['error'] = str(error)
                except BaseException:
                    row['error'] = '<exception message unavailable>'
                row['failed_elapsed_ms'] = elapsed()
            except BaseException:
                pass  # Diagnostics must not replace the original worker failure.
            raise

    def _run(self):
        try:
            while not self.stop.is_set():
                try:
                    stream, _ = self.listener.accept()
                except socket.timeout:
                    continue
                with stream:
                    self._serve(stream)
        except BaseException as error:
            self.failure = error

    def close(self):
        self.stop.set(); self.thread.join(timeout=12); self.listener.close()
        require(not self.thread.is_alive(), "bridge worker did not stop")
        if self.failure is not None:
            raise RuntimeError("witness bridge failed") from self.failure
        require(self.fault is None, "requested witness fault was not exercised")
