export { QPeriaptDerivedKey, QPeriaptEncapsulation, QPeriaptKey,
  QPeriaptKeyPurpose, QPeriaptPolicyUpdate, QPeriaptRuntime,
  QPeriaptSecret } from './q_periapt_sdk_wasm.js';
/** Initialize this entry's SDK-only WebAssembly instance once per realm. */
export default function initialize(): Promise<void>;
