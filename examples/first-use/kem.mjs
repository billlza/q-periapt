// SPDX-License-Identifier: Apache-2.0 OR MIT
import {readFileSync} from 'node:fs';
import {timingSafeEqual} from 'node:crypto';
import {QPeriaptRuntime, QPeriaptKeyPurpose} from 'q-periapt-sdk-wasm';

const fixture = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const bytes = s => Uint8Array.from(Buffer.from(s, 'hex'));
const text = s => new TextEncoder().encode(s);
const owners = [];
function own(value) { owners.push(value); return value; }
function peer() {
  return own(new QPeriaptRuntime(text(fixture.policy_toml), bytes(fixture.signature),
    bytes(fixture.verification_key), new Uint8Array(), 2, 1));
}
try {
  const alice = peer(), bob = peer();
  const receiver = own(bob.generate_key());
  const ctx = text('first-use/v1');
  const enc = own(alice.encapsulate(receiver.public_key(), ctx));
  const left = own(enc.take_secret()), right = own(receiver.decapsulate(enc.ciphertext(), ctx));
  const label = text('first-use/v1/aes256');
  const a = own(left.derive_key(QPeriaptKeyPurpose.Exporter, label, ctx)).export_for_protocol();
  try {
    const b = own(right.derive_key(QPeriaptKeyPurpose.Exporter, label, ctx)).export_for_protocol();
    try {
      if (a.length !== 32 || !timingSafeEqual(a, b)) throw new Error('derived keys differ');
    } finally { b.fill(0); }
  } finally { a.fill(0); }
  console.log('KEM: both peers derived the same 32-byte application key');
} finally {
  for (const value of owners.reverse()) { value.close(); value.free(); }
}
