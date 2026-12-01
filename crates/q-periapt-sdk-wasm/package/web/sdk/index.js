// SPDX-License-Identifier: Apache-2.0 OR MIT
import init from './q_periapt_sdk_wasm.js';
export { QPeriaptDerivedKey, QPeriaptEncapsulation, QPeriaptKey,
  QPeriaptKeyPurpose, QPeriaptPolicyUpdate, QPeriaptRuntime,
  QPeriaptSecret } from './q_periapt_sdk_wasm.js';

let initialization;
/** Initialize this entry's SDK-only WebAssembly instance once per realm. */
export default function initialize() {
  initialization ??= init().then(() => undefined);
  return initialization;
}
