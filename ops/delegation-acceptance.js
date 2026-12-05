import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { ask } from '../dns/client.js';

// End-to-end exercise of bounded suffix delegation: the central root signs
// grants, groups publish their own directories, the root shrinks/revokes a
// grant, and a prepared-but-unstarted directory is observed through a shrink.
const directory = mkdtempSync(join(tmpdir(), 'exhibit-delegation-'));
const root = generateKeyPairSync('ed25519');
const alpha = generateKeyPairSync('ed25519');
const beta = generateKeyPairSync('ed25519');
const gamma = generateKeyPairSync('ed25519');

function pem(key, type) {
  return key.export({ format: 'pem', type });
}
writeFileSync(join(directory, 'root-public.pem'), pem(root.publicKey, 'spki'));
writeFileSync(join(directory, 'root-private.pem'), pem(root.privateKey, 'pkcs8'), { mode: 0o600 });
writeFileSync(join(directory, 'alpha-private.pem'), pem(alpha.privateKey, 'pkcs8'), { mode: 0o600 });
writeFileSync(join(directory, 'beta-private.pem'), pem(beta.privateKey, 'pkcs8'), { mode: 0o600 });
const alphaSpki = alpha.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
const betaSpki = beta.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
const gammaSpki = gamma.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');

const STATION = 'pavilion';
const T0 = Date.now() - 60_000;
const HORIZON = T0 + 3600_000;
const database = join(directory, 'pavilion.sqlite');
const base = ['--station', STATION, '--database', database, '--public-key', join(directory, 'root-public.pem')];

function cli(args) {
  const result = spawnSync(process.execPath, ['ops/cli.js', ...args], { encoding: 'utf8', timeout: 8000 });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}
function writeJson(name, value) {
  const path = join(directory, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
}
function signRoot(input, name) {
  const sealed = join(directory, name);
  writeFileSync(sealed, JSON.stringify(cli(['sign', '--input', input,
    '--private-key', join(directory, 'root-private.pem')])));
  return sealed;
}
function signSub(input, keyName, name) {
  const sealed = join(directory, name);
  writeFileSync(sealed, JSON.stringify(cli(['sign-sub', '--input', input,
    '--private-key', join(directory, keyName)])));
  return sealed;
}

const profiles = [
  { id: 'visitor', zones: ['public.event.test'] },
  { id: 'staff', zones: ['staff.event.test'] },
];
function rootPolicy(serial, delegations, records = []) {
  return {
    version: 1, station: STATION, serial, notBefore: T0, notAfter: HORIZON,
    profiles, records, delegations,
  };
}
function grant(serial, group, spki, zones) {
  return { serial, group, profile: 'visitor', zones, publicKey: spki,
    notBefore: T0, notAfter: HORIZON };
}
function subPolicy(group, grantSerial, serial, records, window = {}) {
  return {
    version: 1, station: STATION, group, grantSerial, serial,
    notBefore: window.notBefore ?? T0, notAfter: window.notAfter ?? HORIZON, records,
  };
}
function aRecord(name, address, window = {}) {
  return { name, profile: 'visitor', ttl: 30,
    startsAt: window.startsAt ?? T0, endsAt: window.endsAt ?? HORIZON,
    addresses: [address] };
}
function subRecord(name, address, window = {}) {
  return { name, ttl: 30, startsAt: window.startsAt ?? T0, endsAt: window.endsAt ?? HORIZON,
    addresses: [address] };
}

// Names used across the scenario.
const reservedName = 'welcome.alpha.public.event.test'; // root-managed inside alpha's suffix
const alphaName = 'booth.alpha.public.event.test';
const deepName = 'deep.booth.alpha.public.event.test';
const keepName = 'sign.keep.alpha.public.event.test';
const betaName = 'desk.beta.public.event.test';
const otherName = 'stand.other.public.event.test';
const unpublishedName = 'soon.alpha.public.event.test';
const gammaName = 'guide.gamma.public.event.test'; // grant exists, group never publishes

async function boot() {
  const child = spawn(process.execPath, ['ops/cli.js', 'serve', ...base,
    '--listen', 'visitor:0', '--listen', 'staff:0'], { stdio: ['ignore', 'pipe', 'inherit'] });
  const ready = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Station did not start')), 5000);
    let text = '';
    child.once('exit', (code) => { clearTimeout(timeout); reject(new Error(`Station exited ${code}`)); });
    child.stdout.on('data', (chunk) => {
      text += chunk;
      if (text.includes('\n')) {
        clearTimeout(timeout);
        resolve(JSON.parse(text.split('\n')[0]));
      }
    });
  });
  const ports = Object.fromEntries(ready.endpoints.map((entry) => [entry.profile, entry.port]));
  return { child, ports };
}
async function halt(child) {
  if (child.exitCode === null) {
    child.kill('SIGTERM');
    await once(child, 'exit');
  }
}

async function dns(port, name) {
  return ask({ port, name });
}

let server;
try {
  // ---- 1. Central authorizes two groups with bounded, non-overlapping suffixes. ----
  const root1 = rootPolicy(1, [
    grant(1, 'alpha', alphaSpki, ['alpha.public.event.test']),
    grant(2, 'beta', betaSpki, ['beta.public.event.test']),
    grant(3, 'gamma', gammaSpki, ['gamma.public.event.test']),
  ], [aRecord(reservedName, '192.0.2.1')]);
  const root1Signed = signRoot(writeJson('root1.json', root1), 'root1-signed.json');
  cli(['stage', ...base, '--input', root1Signed]);
  cli(['activate', ...base, '--serial', '1', '--expects', 'none']);

  // A group key cannot sign outside its grant, nor over a root reserved name.
  const overreach = subPolicy('alpha', 1, 1, [subRecord('booth.gamma.public.event.test', '192.0.2.66')]);
  assert.throws(() => cli(['stage-sub', ...base, '--input',
    signSub(writeJson('overreach.json', overreach), 'alpha-private.pem', 'overreach-signed.json')]),
    /grant_out_of_zone/);
  const collision = subPolicy('alpha', 1, 1, [subRecord(reservedName, '192.0.2.66')]);
  assert.throws(() => cli(['stage-sub', ...base, '--input',
    signSub(writeJson('collision.json', collision), 'alpha-private.pem', 'collision-signed.json')]),
    /reserved_name/);

  // ---- 2. Groups publish their own directories with their own keys. ----
  const alphaSub1 = subPolicy('alpha', 1, 1, [subRecord(alphaName, '192.0.2.64')]);
  const alpha1Signed = signSub(writeJson('alpha1.json', alphaSub1), 'alpha-private.pem', 'alpha1-signed.json');
  cli(['stage-sub', ...base, '--input', alpha1Signed]);
  cli(['activate-sub', ...base, '--grant', '1', '--serial', '1', '--expects', 'none']);
  const betaSub1 = subPolicy('beta', 2, 1, [subRecord(betaName, '192.0.2.80')]);
  const beta1Signed = signSub(writeJson('beta1.json', betaSub1), 'beta-private.pem', 'beta1-signed.json');
  cli(['stage-sub', ...base, '--input', beta1Signed]);
  cli(['activate-sub', ...base, '--grant', '2', '--serial', '1', '--expects', 'none']);

  // ---- 3. A prepared, not-yet-started directory exists BEFORE the shrink. ----
  const futureStart = Date.now() + 300_000;
  const alphaSub2Prepared = subPolicy('alpha', 1, 2, [
    subRecord(alphaName, '192.0.2.66', { startsAt: futureStart, endsAt: HORIZON }),
    subRecord(deepName, '192.0.2.67', { startsAt: futureStart, endsAt: HORIZON }),
  ], { notBefore: futureStart, notAfter: HORIZON });
  const preparedSigned = signSub(writeJson('alpha2.json', alphaSub2Prepared),
    'alpha-private.pem', 'alpha2-signed.json');
  cli(['stage-sub', ...base, '--input', preparedSigned]);

  server = await boot();
  const port = server.ports.visitor;

  // Baseline queries from the same client.
  assert.deepEqual((await dns(port, alphaName)).addresses, ['192.0.2.64']);
  assert.deepEqual((await dns(port, betaName)).addresses, ['192.0.2.80']);
  assert.deepEqual((await dns(port, reservedName)).addresses, ['192.0.2.1']);
  const preparedNow = await dns(port, unpublishedName);
  assert.equal(preparedNow.rcode, 3); // not published anywhere -> NXDOMAIN
  // The prepared future directory is visible to the operator but answers nothing yet.
  const preparedExplain = cli(['explain', ...base, '--profile', 'visitor', '--name', deepName]);
  assert.equal(preparedExplain.response.code, 3);
  assert.equal(preparedExplain.selection.grants[0].stagedSubSerial, 2);
  assert.equal(preparedExplain.publication.notPublished, true);
  // A granted group that has never published is refused, distinct from an absent name.
  const neverPublished = await dns(port, gammaName);
  assert.equal(neverPublished.rcode, 5);
  const neverExplain = cli(['explain', ...base, '--profile', 'visitor', '--name', gammaName]);
  assert.equal(neverExplain.reason, 'delegation-unpublished');
  assert.equal(neverExplain.publication.noAuthority, true);
  assert.equal(neverExplain.selection.grants[0].hasHistory, false);

  // Operator can see which root authorization and sub signature back an answer.
  const alphaExplain = cli(['explain', ...base, '--profile', 'visitor', '--name', alphaName]);
  assert.equal(alphaExplain.provenance.kind, 'delegated');
  assert.equal(alphaExplain.provenance.rootSerial, 1);
  assert.equal(alphaExplain.provenance.grantSerial, 1);
  assert.equal(alphaExplain.provenance.group, 'alpha');
  assert.equal(alphaExplain.provenance.subSerial, 1);
  assert.equal(alphaExplain.provenance.keyFingerprint.length, 64);
  const rootExplain = cli(['explain', ...base, '--profile', 'visitor', '--name', reservedName]);
  assert.equal(rootExplain.provenance.kind, 'root');
  assert.equal(rootExplain.selection.reserved, true);

  // ---- 4. Central shrinks alpha's suffix; beta and the root name keep serving. ----
  const root2 = rootPolicy(2, [
    grant(1, 'alpha', alphaSpki, ['keep.alpha.public.event.test']),
    grant(2, 'beta', betaSpki, ['beta.public.event.test']),
  ], [aRecord(reservedName, '192.0.2.1')]);
  const root2Signed = signRoot(writeJson('root2.json', root2), 'root2-signed.json');
  cli(['stage', ...base, '--input', root2Signed]);
  const cutover = cli(['activate', ...base, '--serial', '2', '--expects', '1']);
  assert.deepEqual(cutover.reconciled.map((entry) => entry.outcome).sort(),
    ['candidate-rejected', 'shrunk']);

  // The old delegated name can no longer be answered; a higher sub version cannot restore it.
  const shrunkAnswer = await dns(port, alphaName);
  assert.equal(shrunkAnswer.rcode, 3);
  assert.deepEqual(shrunkAnswer.addresses, []);
  assert.throws(() => cli(['activate-sub', ...base, '--grant', '1', '--serial', '2', '--expects', 'none']),
    /not_staged/);
  assert.throws(() => cli(['stage-sub', ...base, '--input', preparedSigned]), /grant_out_of_zone/);
  // The deep name from the late higher revision is gone as well.
  assert.equal((await dns(port, deepName)).rcode, 3);
  // Other group and the root reserved name are unaffected.
  assert.deepEqual((await dns(port, betaName)).addresses, ['192.0.2.80']);
  assert.deepEqual((await dns(port, reservedName)).addresses, ['192.0.2.1']);
  // A name inside the profile but outside every suffix is simply not published.
  assert.equal((await dns(port, otherName)).rcode, 3);
  // Gamma's grant already disappeared in this root revision: now NXDOMAIN, not refused.
  assert.equal((await dns(port, gammaName)).rcode, 3);

  // The shrunken name is distinguishable from "no authority": explain shows no matching grant.
  const shrunkExplain = cli(['explain', ...base, '--profile', 'visitor', '--name', alphaName]);
  assert.equal(shrunkExplain.selection.grants.length, 0);
  assert.equal(shrunkExplain.publication.notPublished, true);
  assert.equal(shrunkExplain.publication.noAuthority, false);

  // ---- 5. Alpha re-acquires a legal scope inside the reduced suffix. ----
  const alphaSub3 = subPolicy('alpha', 1, 3, [subRecord(keepName, '192.0.2.90')]);
  const alpha3Signed = signSub(writeJson('alpha3.json', alphaSub3),
    'alpha-private.pem', 'alpha3-signed.json');
  cli(['stage-sub', ...base, '--input', alpha3Signed]);
  cli(['activate-sub', ...base, '--grant', '1', '--serial', '3', '--expects', 'none']);
  assert.deepEqual((await dns(port, keepName)).addresses, ['192.0.2.90']);
  const keepExplain = cli(['explain', ...base, '--profile', 'visitor', '--name', keepName]);
  assert.equal(keepExplain.provenance.grantSerial, 1);
  assert.equal(keepExplain.provenance.subSerial, 3);

  // ---- 6. Central revokes alpha entirely; beta still serves. ----
  const root3 = rootPolicy(3, [grant(2, 'beta', betaSpki, ['beta.public.event.test'])],
    [aRecord(reservedName, '192.0.2.1')]);
  const root3Signed = signRoot(writeJson('root3.json', root3), 'root3-signed.json');
  cli(['stage', ...base, '--input', root3Signed]);
  const revoke = cli(['activate', ...base, '--serial', '3', '--expects', '2']);
  assert.deepEqual(revoke.reconciled, [{ grantSerial: 1, outcome: 'revoked' }]);
  assert.equal((await dns(port, keepName)).rcode, 3);
  assert.deepEqual((await dns(port, betaName)).addresses, ['192.0.2.80']);
  assert.deepEqual((await dns(port, reservedName)).addresses, ['192.0.2.1']);

  // ---- 7. Durable audit trail and operator views remain consistent after restart. ----
  await halt(server.child);
  server = await boot();
  const port2 = server.ports.visitor;
  assert.deepEqual((await dns(port2, betaName)).addresses, ['192.0.2.80']);
  assert.equal((await dns(port2, keepName)).rcode, 3);
  const audit = cli(['audit', ...base]);
  assert.equal(audit.consistent, true);
  assert.ok(audit.grantSnapshots >= 4);
  assert.ok(audit.subRevisions >= 3);
  const delegations = cli(['delegations', ...base]);
  assert.equal(delegations.rootSerial, 3);
  assert.deepEqual(delegations.grants.map((entry) => entry.group), ['beta']);
  const events = cli(['delegation-changes', ...base, '--after', '0', '--limit', '50']);
  const operations = [...new Set(events.items.map((entry) => entry.operation))];
  for (const expected of ['sub-staged', 'sub-activated', 'delegation-shrunk', 'delegation-revoked']) {
    assert.ok(operations.includes(expected), `missing lifecycle event ${expected}`);
  }
  const history = cli(['sub-revision', ...base, '--grant', '1', '--serial', '1']);
  assert.equal(history.lifecycle, 'historical');
  assert.ok(history.activities.some((entry) => entry.operation === 'delegation-shrunk'));

  console.log(JSON.stringify({
    grantsIssued: 3,
    overreachRejected: ['grant_out_of_zone', 'reserved_name'],
    rootReservedStillServed: reservedName,
    shrink: { refusedOrGone: [alphaName, deepName], keptServing: [betaName, reservedName] },
    reacquired: keepName,
    revocation: { alpha: 'nxdomain-after-revoke', beta: betaName },
    provenanceSample: {
      root: rootExplain.provenance,
      delegated: { grantSerial: alphaExplain.provenance.grantSerial,
        subSerial: alphaExplain.provenance.subSerial, group: alphaExplain.provenance.group,
        keyFingerprint: alphaExplain.provenance.keyFingerprint },
    },
    audit: { consistent: audit.consistent, grantSnapshots: audit.grantSnapshots,
      subRevisions: audit.subRevisions, events: operations },
  }, null, 2));
} finally {
  if (server) {
    await halt(server.child);
  }
  rmSync(directory, { recursive: true, force: true });
}
