#!/usr/bin/env python3
"""Real-provider checks for invocation-local public signature arithmetic reuse."""
# SPDX-License-Identifier: Apache-2.0 OR MIT
from contextlib import redirect_stderr, redirect_stdout
from contextvars import copy_context
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import enrollment_exchange as fixture
from cryptography.exceptions import InvalidSignature
from qperiapt_continuity_reference import identity, session_cli, wire as implementation, witness
from qperiapt_continuity_reference.enrollment_client import EnrollmentClient
from qperiapt_continuity_reference.wire import SigningKey, VerificationKey, verification_scope


class VerificationChecks(unittest.TestCase):
    def setUp(self):
        self.signer = SigningKey()
        self.key = self.signer.public()
        self.body = b'public signature reuse fixture'
        self.envelope = self.signer.sign(1, self.body)

    def counter(self):
        return patch.object(implementation, '_verify_signatures', wraps=implementation._verify_signatures)

    def test_success_is_reused_only_inside_one_scope(self):
        with self.counter() as arithmetic:
            for _ in range(2):
                self.assertEqual(self.key.open(self.envelope, 1), self.body)
            self.assertEqual(arithmetic.call_count, 2)
            with verification_scope() as cache:
                for _ in range(2):
                    self.assertEqual(self.key.open(self.envelope, 1), self.body)
                self.assertEqual(arithmetic.call_count, 3)
                self.assertEqual(len(cache.entries), 1)
                self.assertEqual(cache.bytes, len(self.key.raw) + len(self.envelope) + len(implementation.IDENTITY))
            self.assertTrue(cache.closed)
            self.assertEqual((len(cache.entries), cache.bytes), (0, 0))
            self.key.open(self.envelope, 1)
            self.assertEqual(arithmetic.call_count, 4)
        self.assertIsNone(implementation._VERIFICATIONS.get())

    def test_full_key_wire_purpose_and_size_are_separate_inputs(self):
        other = SigningKey()
        changed = bytearray(self.envelope); changed[4] ^= 1
        with self.counter() as arithmetic, verification_scope() as cache:
            self.key.open(self.envelope, 1)
            for key, envelope, purpose in ((other.public(), self.envelope, 1),
                                           (self.key, bytes(changed), 1),
                                           (self.key, self.envelope, 2)):
                with self.subTest(purpose=purpose, different_key=key.raw != self.key.raw), self.assertRaises(InvalidSignature):
                    key.open(envelope, purpose)
            self.assertEqual(arithmetic.call_count, 4)
            self.assertEqual(len(cache.entries), 1)
            with self.assertRaisesRegex(ValueError, 'signed body size'):
                self.key.open(self.envelope, 1, len(self.body) + 1)
            self.assertEqual(arithmetic.call_count, 4)
            self.assertEqual(self.key.open(self.envelope, 1, len(self.body)), self.body)
            self.key.open(self.envelope, 1, len(self.body))
            self.assertEqual(arithmetic.call_count, 5)
            fresh = self.signer.sign(1, self.body)
            self.assertNotEqual(fresh, self.envelope)
            self.key.open(fresh, 1)
            other.public().open(other.sign(1, self.body), 1)
            self.assertEqual(arithmetic.call_count, 7)
            self.assertEqual(len(cache.entries), 4)

    def test_provider_algorithm_and_domain_changes_do_not_hit(self):
        with self.counter() as arithmetic, verification_scope():
            self.key.open(self.envelope, 1)
            with patch.object(implementation, '_rust', object()):
                self.key.open(self.envelope, 1)
                self.key.open(self.envelope, 1)
            self.assertEqual(arithmetic.call_count, 2)
            with patch.object(implementation.ec, 'ECDSA', wraps=implementation.ec.ECDSA):
                self.key.open(self.envelope, 1)
            self.assertEqual(arithmetic.call_count, 3)
            with patch.object(implementation, 'IDENTITY', implementation.IDENTITY + b'/different'):
                with self.assertRaises(InvalidSignature):
                    self.key.open(self.envelope, 1)
            self.assertEqual(arithmetic.call_count, 4)
            self.key.open(self.envelope, 1)
            self.assertEqual(arithmetic.call_count, 4)

    def test_each_signature_must_pass_and_failures_are_never_retained(self):
        pq = bytearray(self.envelope); pq[4 + len(self.body)] ^= 1
        r = int.from_bytes(self.envelope[-64:-32], 'big')
        different_r = r % (implementation.ORDER - 1) + 1
        classic = self.envelope[:-64] + different_r.to_bytes(32, 'big') + self.envelope[-32:]
        with self.counter() as arithmetic, verification_scope() as cache:
            self.key.open(self.envelope, 1)
            for bad in (bytes(pq), classic):
                for _ in range(2):
                    with self.assertRaises(InvalidSignature):
                        self.key.open(bad, 1)
            self.assertEqual(arithmetic.call_count, 5)
            self.assertEqual(len(cache.entries), 1)
            s = int.from_bytes(self.envelope[-32:], 'big')
            high_s = self.envelope[:-32] + (implementation.ORDER - s).to_bytes(32, 'big')
            with self.assertRaisesRegex(ValueError, 'noncanonical ECDSA'):
                self.key.open(high_s, 1)
            for malformed in (self.envelope[:-1], self.envelope + b'\0'):
                with self.assertRaises(ValueError):
                    self.key.open(malformed, 1)
            self.assertEqual(arithmetic.call_count, 5)

    def test_mutable_buffers_keep_full_verification_and_return_semantics(self):
        with self.counter() as arithmetic, verification_scope() as cache:
            self.key.open(self.envelope, 1)
            for wrapper in (bytearray, memoryview):
                backing = bytearray(self.envelope)
                envelope = backing if wrapper is bytearray else memoryview(backing)
                for _ in range(2):
                    result = self.key.open(envelope, 1)
                    self.assertIs(type(result), wrapper)
                    self.assertEqual(result, self.body)
                envelope[4] ^= 1
                if wrapper is memoryview:
                    self.assertNotEqual(result, self.body)
                with self.assertRaises(InvalidSignature):
                    self.key.open(envelope, 1)
            self.assertEqual(arithmetic.call_count, 7)
            self.assertEqual(len(cache.entries), 1)
            for wrapper in (bytearray, memoryview):
                with self.assertRaises(TypeError):
                    VerificationKey(wrapper(self.key.raw))

    def test_nested_fresh_and_escaped_contexts_are_isolated(self):
        with self.counter() as arithmetic:
            with verification_scope() as outer:
                self.key.open(self.envelope, 1)
                escaped = copy_context()
                with verification_scope() as inner:
                    self.assertIsNot(inner, outer)
                    self.key.open(self.envelope, 1)
                    self.key.open(self.envelope, 1)
                self.assertTrue(inner.closed)
                self.assertIs(implementation._VERIFICATIONS.get(), outer)
                self.key.open(self.envelope, 1)
                self.assertEqual(arithmetic.call_count, 2)
            escaped.run(self.key.open, self.envelope, 1)
            self.assertEqual(arithmetic.call_count, 3)
            self.assertEqual((len(outer.entries), outer.bytes), (0, 0))
            with verification_scope():
                self.key.open(self.envelope, 1)
            self.assertEqual(arithmetic.call_count, 4)
        self.assertIsNone(implementation._VERIFICATIONS.get())

    def test_concurrent_scopes_are_distinct_and_late_success_cannot_repopulate(self):
        barrier = threading.Barrier(2, timeout=5)
        outcomes = []; errors = []; scopes = []
        def independent():
            try:
                with verification_scope() as cache:
                    scopes.append(cache); barrier.wait()
                    for _ in range(2):
                        outcomes.append(self.key.open(self.envelope, 1))
            except BaseException as error:
                errors.append(error)
        with self.counter() as arithmetic:
            threads = [threading.Thread(target=independent) for _ in range(2)]
            for thread in threads: thread.start()
            for thread in threads: thread.join(timeout=6)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            if errors: raise errors[0]
            self.assertEqual(outcomes, [self.body] * 4)
            self.assertEqual(arithmetic.call_count, 2)
            self.assertIsNot(scopes[0], scopes[1])
            self.assertTrue(all(cache.closed and not cache.entries and cache.bytes == 0 for cache in scopes))
        entered = threading.Event(); release = threading.Event(); outcomes.clear()
        original = implementation._verify_signatures
        def delayed(*values):
            entered.set()
            if not release.wait(timeout=5): raise TimeoutError('test did not release signature verification')
            return original(*values)
        def late():
            try: outcomes.append(self.key.open(self.envelope, 1))
            except BaseException as error: errors.append(error)
        thread = None
        with patch.object(implementation, '_verify_signatures', side_effect=delayed):
            try:
                with verification_scope() as cache:
                    copied = copy_context()
                    thread = threading.Thread(target=lambda: copied.run(late)); thread.start()
                    self.assertTrue(entered.wait(timeout=3))
                self.assertTrue(cache.closed)
            finally:
                release.set()
                if thread is not None: thread.join(timeout=6)
            self.assertFalse(thread.is_alive())
            if errors: raise errors[0]
            self.assertEqual(outcomes, [self.body])
            self.assertEqual((len(cache.entries), cache.bytes), (0, 0))

    def test_entry_and_byte_limits_evict_lru_without_changing_results(self):
        envelopes = [self.signer.sign(1, bytes([index])) for index in range(3)]
        with patch.object(implementation, '_MAX_VERIFIED_ENTRIES', 2), self.counter() as arithmetic, verification_scope() as cache:
            for index in (0, 1, 0, 2, 0, 1):
                self.assertEqual(self.key.open(envelopes[index], 1), bytes([index]))
            self.assertEqual(arithmetic.call_count, 4)
            self.assertEqual(len(cache.entries), 2)
            self.assertLessEqual(cache.bytes, implementation._MAX_VERIFIED_BYTES)
        size = len(self.key.raw) + len(envelopes[0]) + len(implementation.IDENTITY)
        with patch.object(implementation, '_MAX_VERIFIED_BYTES', 2 * size - 1), self.counter() as arithmetic, verification_scope() as cache:
            for index in (0, 1, 0): self.key.open(envelopes[index], 1)
            self.assertEqual(arithmetic.call_count, 3)
            self.assertEqual((len(cache.entries), cache.bytes), (1, size))
        with patch.object(implementation, '_MAX_VERIFIED_BYTES', size - 1), self.counter() as arithmetic, verification_scope() as cache:
            for _ in range(2): self.key.open(envelopes[0], 1)
            self.assertEqual(arithmetic.call_count, 2)
            self.assertEqual((len(cache.entries), cache.bytes), (0, 0))

    def test_cached_signatures_still_reject_expiry_changed_roster_and_checkpoint(self):
        issuer = fixture.ExchangeChecks('runTest'); issuer._testMethodName = self._testMethodName
        issuer.setUp(); self.addCleanup(issuer.tearDown)
        checkpoint = issuer.membership_json['roster']['checkpoint']
        pin = identity.DevicePin(issuer.root.public(), issuer.account, checkpoint['version'], bytes(checkpoint['digest']),
                                 issuer.offer.intent.device, 1)
        roster = fixture.exchange.encoded(issuer.membership_json['roster']['bytes'], 8192)
        with self.counter() as arithmetic, verification_scope():
            identity.verify_device(pin, issuer.certificate, roster, issuer.family, issuer.now)
            self.assertEqual(arithmetic.call_count, 2)
            with self.assertRaisesRegex(ValueError, 'expired'):
                identity.verify_device(pin, issuer.certificate, roster, issuer.family, issuer.end)
            self.assertEqual(arithmetic.call_count, 2)
            removed, commitment = issuer.roster(3, False)
            current = replace(pin, roster_version=3, roster_digest=commitment)
            identity.roster(current, removed, expected=current.checkpoint())
            self.assertEqual(arithmetic.call_count, 3)
            with self.assertRaisesRegex(ValueError, 'device absent'):
                identity.verify_device(current, issuer.certificate, removed, issuer.family, issuer.now)
            with self.assertRaisesRegex(ValueError, 'checkpoint pin'):
                identity.verify_device(replace(pin, roster_digest=os.urandom(32)), issuer.certificate,
                                       roster, issuer.family, issuer.now)
            self.assertEqual(arithmetic.call_count, 3)

    def test_witness_queries_keep_fresh_nonce_and_reject_cached_previous_reply(self):
        authority = SigningKey(); pin = witness.Pin(os.urandom(32), authority.public())
        subject = os.urandom(96); operation = witness.Operation.query()
        head = witness.Head(1, 1, os.urandom(32)); requests = []; replies = []
        def transport(request, _deadline):
            body = self.key.open(request, 7, 297); requests.append(body)
            if len(requests) == 3: return replies[0]
            response = (b'QPANRS01' + pin.binding + subject + witness.commitment(b'REQUEST', body)
                        + witness.commitment(b'COMMAND', pin.binding + subject + operation.wire())
                        + b'\1' + head.wire() + b'\0' + bytes(32))
            replies.append(authority.sign(8, response))
            return replies[-1]
        client = witness.Client(pin, subject, self.signer, transport)
        self.addCleanup(client.close)
        with self.counter() as arithmetic, verification_scope():
            for _ in range(2): self.assertEqual(client.exchange(operation).head, head)
            self.assertEqual(arithmetic.call_count, 4)
            with self.assertRaisesRegex(ValueError, 'witness reply attempt/scope'):
                client.exchange(operation)
            self.assertEqual(arithmetic.call_count, 5)  # Fresh request verified; old reply math was already verified.
            self.assertEqual(len(requests), 3)
            self.assertEqual(len(set(body[168:200] for body in requests)), 3)
            self.assertIsNone(client.signer)

    def test_cli_admits_provider_before_scope_and_closes_it_after_owner_error(self):
        # Force a leading '-' in the base64url ID so option parsing is exercised on every run.
        session = b'\xf8' + os.urandom(31); scopes = []
        argv = ['--provider-root', str(fixture.args.provider_root), '--directory', str(fixture.args.private_output),
                '--client-id', os.urandom(32).hex(), '--key-file', str(fixture.args.private_output / 'unused-key'),
                'next', '--session=' + fixture.b64(session)]
        bad_provider = argv.copy(); bad_provider[1] = str(fixture.args.private_output / 'absent-provider')
        with patch.object(implementation, 'verification_scope', wraps=verification_scope) as scope:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(session_cli.main(bad_provider), 1)
            scope.assert_not_called()
        test = self
        class Connection:
            identity = session
            fail = False
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def next_id(self, _run):
                scopes.append(implementation._VERIFICATIONS.get())
                for _ in range(2): test.assertEqual(test.key.open(test.envelope, 1), test.body)
                if self.fail: raise ValueError('operation fixture error')
                return os.urandom(32)
        class Owner:
            fail = False
            def reopen_connection(self, *_args, **_kwargs):
                connection = Connection(); connection.fail = self.fail; return connection
            def close(self):
                if self.fail: raise OSError('owner cleanup fixture error')
        owner = Owner()
        with patch.object(EnrollmentClient, 'open', return_value=owner), \
                patch.object(session_cli, 'read_file', return_value=os.urandom(32)), self.counter() as arithmetic:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                for _ in range(2): self.assertEqual(session_cli.main(argv), 0)
                owner.fail = True
                with self.assertRaisesRegex(OSError, 'owner cleanup fixture error'):
                    session_cli.main(argv)
            self.assertEqual(arithmetic.call_count, 3)
        self.assertEqual(len(scopes), 3)
        self.assertEqual(len({id(cache) for cache in scopes}), 3)
        self.assertTrue(all(cache.closed and not cache.entries and cache.bytes == 0 for cache in scopes))
        self.assertIsNone(implementation._VERIFICATIONS.get())


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(VerificationChecks))
    print(json.dumps({'tests': result.testsRun, 'successful': result.wasSuccessful(),
                      'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
                      'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses),
                      'provider_version': fixture.provider.__version__, 'openssl': fixture.backend.openssl_version_text(),
                      'implementation': str(Path(implementation.__file__).resolve()),
                      'private_fixtures_retained': str(fixture.args.private_output)}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
