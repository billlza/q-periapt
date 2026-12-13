"""Bridge delivery diagnostics with synthetic frames and no cryptographic provider."""
# SPDX-License-Identifier: Apache-2.0 OR MIT
import hashlib
import importlib.util
from pathlib import Path
import sys
import tempfile
import threading
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


wire_module = ModuleType('qperiapt_continuity_reference.wire')
wire_module.require = require
spec = importlib.util.spec_from_file_location(
    'witness_bridge_diagnostics_fixture', ROOT / 'research/continuity-openssl-peer/witness_fixture.py')
fixture = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, {'qperiapt_continuity_reference.wire': wire_module}):
    spec.loader.exec_module(fixture)

REQUEST = bytes(204) + b'\x01' + bytes(3469)
REPLY = b'public toy reply' + bytes(3659 - len(b'public toy reply'))
PHASES = ['read', 'request-retained', 'native-dispatch', 'native-complete',
          'reply-retained', 'send-complete']


class Clock:
    def __init__(self):
        self.value = 100.0

    def monotonic(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class Stream:
    def __init__(self, clock, *, send_error=None, read_error=None, on_send=None):
        self.clock = clock
        self.request = bytearray(len(REQUEST).to_bytes(4, 'big') + REQUEST)
        self.send_error, self.read_error, self.on_send = send_error, read_error, on_send
        self.timeouts, self.sent = [], []
        self.attempt = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def settimeout(self, value):
        self.timeouts.append(value)

    def recv(self, size):
        self.clock.advance(.002)
        if self.read_error is not None:
            raise self.read_error
        result = bytes(self.request[:size]); del self.request[:size]
        return result

    def sendall(self, data):
        self.attempt = data
        if self.on_send is not None:
            self.on_send(data)
        self.clock.advance(.004)
        if self.send_error is not None:
            raise self.send_error
        self.sent.append(data)


class WitnessBridgeDiagnostics(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(); self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.case = 0

    def bridge(self, *, result=b'\x01' + REPLY, error=None, fault=None):
        self.case += 1
        output = self.root / str(self.case); output.mkdir()
        clock = Clock()
        def exchange(*args):
            clock.advance(.006)
            if error is not None:
                raise error
            return result
        bridge = object.__new__(fixture.Bridge)
        bridge.native = SimpleNamespace(exchange_record=Mock(side_effect=exchange))
        bridge.output = output
        bridge.lock, bridge.guard = threading.Lock(), threading.Lock()
        bridge.stop = threading.Event(); bridge.failure = None
        bridge.fault = (fault, 1) if fault else None
        bridge.records = []; bridge.index = 0
        return bridge, clock

    def run_worker(self, bridge, clock, stream):
        bridge.listener = SimpleNamespace(accept=Mock(side_effect=[
            (stream, ('127.0.0.1', 1)), AssertionError('worker accepted after original failure')]))
        with patch.object(fixture, 'time', clock):
            bridge._run()

    def stages(self, row, expected):
        self.assertEqual(list(row['elapsed_ms']), expected)
        values = list(row['elapsed_ms'].values())
        self.assertEqual(values, sorted(values))
        self.assertTrue(all(value >= 0 for value in values))

    def test_success_and_corrupt_preserve_original_reply_and_actual_sent_bytes(self):
        for fault in (None, 'corrupt'):
            with self.subTest(fault=fault):
                bridge, clock = self.bridge(fault=fault)
                def sending(data):
                    self.assertNotIn('delivery', bridge.records[0])
                stream = Stream(clock, on_send=sending)
                with patch.object(fixture, 'time', clock):
                    bridge._serve(stream)
                row = bridge.records[0]
                transport = REPLY if fault is None else REPLY[:-1] + bytes([REPLY[-1] ^ 1])
                self.assertEqual(stream.sent, [len(transport).to_bytes(4, 'big') + transport])
                self.assertEqual((bridge.output / 'witness-attempt-0.request').read_bytes(), REQUEST)
                self.assertEqual((bridge.output / 'witness-attempt-0.reply').read_bytes(), REPLY)
                self.assertEqual({key: value for key, value in row.items() if key != 'elapsed_ms'}, {
                    'case': 'witness-attempt-0', 'kind': 1, 'fault': fault,
                    'command_id': REQUEST[140:172].hex(), 'challenge': REQUEST[172:204].hex(),
                    'request_sha256': hashlib.sha256(REQUEST).hexdigest(), 'native_status': 1,
                    'signed_reply_sha256': hashlib.sha256(REPLY).hexdigest(),
                    'transport_reply_sha256': hashlib.sha256(transport).hexdigest(),
                    'delivery': 'corrupted_by_fixture' if fault else 'sent',
                })
                bridge.native.exchange_record.assert_called_once_with('witness-attempt-0', 31, REQUEST)
                self.stages(row, PHASES)
                self.assertEqual(row['elapsed_ms']['native-complete'] - row['elapsed_ms']['native-dispatch'], 6)
                self.assertEqual(row['elapsed_ms']['send-complete'] - row['elapsed_ms']['reply-retained'], 4)
                self.assertEqual(stream.timeouts[0], 10)
                self.assertAlmostEqual(stream.timeouts[-1], 9.990)

    def test_send_failure_never_claims_sent_and_keeps_original_worker_error(self):
        bridge, clock = self.bridge()
        error = BrokenPipeError('controlled send failure')
        stream = Stream(clock, send_error=error)
        self.run_worker(bridge, clock, stream)
        self.assertIs(bridge.failure, error)
        row = bridge.records[0]
        self.assertNotIn('delivery', row)
        self.assertEqual((row['phase'], row['error_type'], row['error']),
                         ('send-complete', 'BrokenPipeError', 'controlled send failure'))
        self.assertEqual(stream.sent, [])
        self.assertEqual(stream.attempt, len(REPLY).to_bytes(4, 'big') + REPLY)
        self.assertEqual((bridge.output / 'witness-attempt-0.reply').read_bytes(), REPLY)
        self.stages(row, PHASES[:-1])
        self.assertGreater(row['failed_elapsed_ms'], row['elapsed_ms']['reply-retained'])

    def test_native_rejection_and_fixture_cuts_keep_their_classifications(self):
        for fault, result, delivery, completed in (
                (None, b'\x02controlled native refusal', 'native_rejected_no_signed_reply', 4),
                ('before', b'\x01' + REPLY, 'not_dispatched_by_fixture', 2),
                ('after', b'\x01' + REPLY, 'signed_reply_withheld_by_fixture', 5)):
            with self.subTest(delivery=delivery):
                bridge, clock = self.bridge(result=result, fault=fault)
                stream = Stream(clock)
                with patch.object(fixture, 'time', clock):
                    bridge._serve(stream)
                row = bridge.records[0]
                self.assertEqual(row['delivery'], delivery)
                self.assertEqual(stream.sent, [])
                self.assertIsNone(bridge.fault)
                self.stages(row, PHASES[:completed])
                self.assertEqual(bridge.native.exchange_record.call_count, 0 if fault == 'before' else 1)
                self.assertEqual((bridge.output / 'witness-attempt-0.reply').exists(), fault == 'after')
                if fault is None:
                    self.assertEqual((row['native_status'], row['error'], row['phase']),
                                     (2, 'controlled native refusal', 'native-complete'))
                else:
                    self.assertNotIn('error', row)

    def test_read_and_native_timeouts_retain_the_original_exception_and_phase(self):
        for phase, completed in (('read', 0), ('native-complete', 3)):
            with self.subTest(phase=phase):
                error = TimeoutError('controlled ' + phase + ' timeout')
                bridge, clock = self.bridge(error=error if completed else None)
                stream = Stream(clock, read_error=error if not completed else None)
                self.run_worker(bridge, clock, stream)
                self.assertIs(bridge.failure, error)
                row = bridge.records[0]
                self.assertEqual((row['phase'], row['error_type'], row['error']),
                                 (phase, 'TimeoutError', str(error)))
                self.assertNotIn('delivery', row)
                self.stages(row, PHASES[:completed])

    def test_diagnostic_formatting_failure_does_not_replace_worker_error(self):
        class UnprintableError(OSError):
            def __str__(self):
                raise RuntimeError('controlled diagnostic formatter failure')
        error = UnprintableError()
        bridge, clock = self.bridge(error=error)
        self.run_worker(bridge, clock, Stream(clock))
        self.assertIs(bridge.failure, error)
        self.assertEqual((bridge.records[0]['phase'], bridge.records[0]['error_type']),
                         ('native-complete', 'UnprintableError'))
        self.assertEqual(bridge.records[0]['error'], '<exception message unavailable>')


if __name__ == '__main__':
    unittest.main()
