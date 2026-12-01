// SPDX-License-Identifier: Apache-2.0 OR MIT
// Paired cold pages, one warm Chromium process and identical gzip/loopback transport.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile, readdir, writeFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {createRequire} from 'node:module';
import {join} from 'node:path';
import {gzipSync} from 'node:zlib';

const [installed, fixturePath, playwrightPath, executablePath, output] = process.argv.slice(2);
if (!output) throw new Error('usage: node wasm_sdk_startup.mjs INSTALLED FIXTURE PLAYWRIGHT CHROMIUM OUTPUT');
const {chromium} = createRequire(import.meta.url)(playwrightPath);
const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
const fields = ['QPeriaptDerivedKey', 'QPeriaptEncapsulation', 'QPeriaptKey', 'QPeriaptKeyPurpose',
  'QPeriaptPolicyUpdate', 'QPeriaptRuntime', 'QPeriaptSecret', 'default'].sort();
const profiles = ['web', 'web/sdk'];
const routes = new Map();
const modules = {};
for (const profile of profiles) {
  const entries = await readdir(join(installed, profile), {withFileTypes:true});
  for (const {name} of entries.filter(entry => entry.isFile() && /\.(?:m?js|wasm)$/.test(entry.name))) {
    const data = await readFile(join(installed, profile, name));
    const gzip = gzipSync(data, {level: 9});
    const wasm = name.endsWith('.wasm');
    routes.set('/' + profile + '/' + name, {gzip, type: wasm ? 'application/wasm' : 'text/javascript'});
    if (wasm) modules[profile] = {raw: data.length, gzip: gzip.length,
      sha256: createHash('sha256').update(data).digest('hex')};
  }
}
const server = createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/') {
    res.writeHead(200, {'content-type':'text/html'}).end('<!doctype html><title>SDK timing</title>');
    return;
  }
  const file = routes.get(req.url);
  if (req.method !== 'GET' || !file) { res.writeHead(404).end(); return; }
  res.writeHead(200, {'content-type':file.type, 'content-encoding':'gzip',
    'content-length':file.gzip.length, 'cache-control':'no-store'}).end(file.gzip);
});
await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
const origin = 'http://127.0.0.1:' + server.address().port;

async function exercise({profile, other, fixture, fields}) {
  const owned = [];
  function own(value) { owned.push(value); return value; }
  function hex(s) { return Uint8Array.from(s.match(/../g), pair => parseInt(pair,16)); }
  async function sdk(entry) {
    const api = await import('/' + entry + '/index.js');
    const initialization = api.default();
    if (initialization !== api.default()) throw new Error('initializer did not reuse its promise');
    await initialization;
    if (entry === 'web/sdk' && Object.keys(api).sort().join() !== fields.join()) {
      throw new Error('unexpected SDK-only public surface');
    }
    return api;
  }
  function runtime(api) {
    return own(new api.QPeriaptRuntime(new TextEncoder().encode(fixture.policy_toml),
      hex(fixture.signature), hex(fixture.verification_key), new Uint8Array(), 4, 4));
  }
  try {
    const start = performance.now();
    const left = await sdk(profile);
    const sender = runtime(left);
    const receiver = other ? runtime(await sdk(other)) : sender;
    const key = own(receiver.generate_key());
    const context = new Uint8Array([1, 2, 3]);
    const enc = own(sender.encapsulate(key.public_key(), context));
    const firstEncapsulationMs = performance.now() - start;
    const sent = own(enc.take_secret());
    const received = own(key.decapsulate(enc.ciphertext(), context));
    const a = sent.export_for_protocol(), b = received.export_for_protocol();
    try {
      if (a.length !== 32 || !a.every((v,i) => v === b[i])) throw new Error('round trip differs');
    } finally { a.fill(0); b.fill(0); }
    const assets = performance.getEntriesByType('resource').filter(r => new URL(r.name).pathname.startsWith('/web/'));
    const resources = assets.filter(r => r.name.endsWith('.wasm'))
      .map(r => ({path: new URL(r.name).pathname, encoded: r.encodedBodySize, decoded: r.decodedBodySize}));
    return {profile, other, firstEncapsulationMs, encodedAssetBytes:assets.reduce((sum,r) => sum+r.encodedBodySize, 0), resources};
  } finally {
    for (const value of owned.reverse()) { value.close(); value.free(); }
  }
}

let browser;
try {
  browser = await chromium.launch({executablePath, headless:true});
  const observations = [];
  async function run(profile, other = null) {
    const context = await browser.newContext({serviceWorkers:'block'});
    try {
      const page = await context.newPage();
      await page.goto(origin);
      const result = await page.evaluate(exercise, {profile, other, fixture, fields});
      assert.equal(result.resources.length, other ? 2 : 1);
      for (const entry of other ? [profile, other] : [profile]) {
        const resource = result.resources.find(r => r.path === '/' + entry + '/q_periapt_sdk_wasm_bg.wasm');
        assert.equal(resource?.encoded, modules[entry].gzip);
        assert.equal(resource.decoded, modules[entry].raw);
      }
      return result;
    } finally { await context.close(); }
  }
  for (let block = 0; block < 10; block++) {
    for (const entry of (block % 2 ? profiles.toReversed() : profiles)) {
      observations.push({block, ...await run(entry)});
    }
  }
  const interoperability = [await run(profiles[0], profiles[1]), await run(profiles[1], profiles[0])];
  const medians = Object.fromEntries(profiles.map(entry => {
    const times = observations.filter(o => o.profile === entry).map(o => o.firstEncapsulationMs).sort((a,b) => a-b);
    return [entry, (times[4] + times[5])/2];
  }));
  await writeFile(output, JSON.stringify({browser:browser.version(), modules, medians, observations,
    interoperability}, null, 2) + '\n', {flag:'wx'});
  console.log(JSON.stringify({modules, medians, pairs:10, interoperability:interoperability.length}));
} finally {
  try { if (browser) await browser.close(); } finally { server.close(); }
}
