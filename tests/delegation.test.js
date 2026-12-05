import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { signPolicy } from '../policy/document.js';
import { checkSubBinding, normalGrant, normalizeDelegations, signSubPolicy, verifySubPolicy } from '../policy/delegation.js';
import { buildRegistry, decideDelegated } from '../policy/registry.js';
import { lab, NAME, START, VISITOR } from './sample.js';

const T0 = START;
const T_END = START + 120_000;

function groupKey() {
  const keys = generateKeyPairSync('ed25519');
  return {
    keys,
    spki: keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
  };
}

const alpha = groupKey();
const beta = groupKey();

const profiles = [{ id: VISITOR, zones: ['public.event.test'] },
  { id: 'staff', zones: ['staff.event.test', 'public.event.test'] }];

function grant(overrides = {}) {
  return {
    serial: 1, group: 'alpha', profile: VISITOR, zones: ['alpha.public.event.test'],
    publicKey: alpha.spki, notBefore: T0, notAfter: T_END, ...overrides,
  };
}

function rootPolicy(serial, delegations, records = []) {
  return {
    version: 1, station: NAME, serial, notBefore: T0 - 10_000, notAfter: T_END + 10_000,
    profiles, records, delegations,
  };
}

function subPolicy(overrides = {}) {
  return {
    version: 1, station: NAME, group: 'alpha', grantSerial: 1, serial: 1,
    notBefore: T0, notAfter: T_END,
    records: [{ name: 'booth.alpha.public.event.test', ttl: 30, startsAt: T0, endsAt: T_END,
      addresses: ['192.0.2.64'] }],
    ...overrides,
  };
}

test('grants normalize key fingerprints, stay inside profile suffixes and reject overlapping grants', () => {
  const normalized = normalGrant(grant(), profiles, T0 - 10_000, T_END + 10_000);
  assert.equal(normalized.keyFingerprint.length, 64);
  assert.throws(() => normalGrant(grant({ zones: ['alpha.other.test'] }), profiles, T0, T_END),
    { code: 'invalid_zone' });
  assert.throws(() => normalGrant(grant({ profile: 'staff', zones: ['alpha.wrong.event.test'] }),
    profiles, T0, T_END), { code: 'grant_out_of_profile' });
  assert.throws(() => normalizeDelegations([
    grant({ serial: 1, zones: ['alpha.public.event.test'] }),
    grant({ serial: 2, group: 'beta', publicKey: beta.spki,
      zones: ['deep.alpha.public.event.test'] }),
  ], profiles, T0, T_END), { code: 'delegation_overlap' });
  // The same suffix given to different profiles (a shared entrance) is allowed.
  const shared = normalizeDelegations([
    grant({ serial: 1, profile: VISITOR, zones: ['shared.public.event.test'] }),
    grant({ serial: 2, group: 'beta', profile: 'staff', publicKey: beta.spki,
      zones: ['shared.public.event.test'] }),
  ], profiles, T0, T_END);
  assert.equal(shared.length, 2);
  assert.throws(() => normalGrant(grant({ notBefore: T0 - 20_000 }), profiles, T0 - 10_000, T_END),
    { code: 'grant_out_of_window' });
});

test('sub-policy signature is pinned to its group key and cannot be replayed under another grant', () => {
  const envelope = signSubPolicy(subPolicy(), alpha.keys.privateKey);
  const verified = verifySubPolicy(envelope, alpha.keys.publicKey);
  assert.equal(verified.document.grantSerial, 1);
  assert.throws(() => verifySubPolicy(envelope, beta.keys.publicKey), { code: 'bad_signature' });
  const forged = structuredClone(envelope);
  forged.document.records[0].addresses = ['198.51.100.9'];
  assert.throws(() => verifySubPolicy(forged, alpha.keys.publicKey), { code: 'bad_signature' });
  const g = normalGrant(grant(), profiles, T0 - 10_000, T_END + 10_000);
  const root = rootPolicy(1, [g]);
  assert.doesNotThrow(() => checkSubBinding(verified.document, g, root, NAME));
  assert.throws(() => checkSubBinding(verified.document, { ...g, group: 'beta' }, root, NAME),
    { code: 'grant_group_mismatch' });
  assert.throws(() => checkSubBinding(verified.document, { ...g, serial: 9 }, root, NAME),
    { code: 'grant_serial_mismatch' });
});

test('binding rejects names outside the granted suffix and names reserved by the root policy', () => {
  const g = normalGrant(grant(), profiles, T0 - 10_000, T_END + 10_000);
  const reserved = { profile: VISITOR, name: 'booth.alpha.public.event.test', ttl: 10,
    startsAt: T0, endsAt: T_END, addresses: ['192.0.2.1'] };
  const root = rootPolicy(1, [g], [reserved]);
  const outside = checkSubPolicyDocument(subPolicy({ records: [
    { name: 'booth.gamma.public.event.test', ttl: 30, startsAt: T0, endsAt: T_END,
      addresses: ['192.0.2.65'] }] }));
  assert.throws(() => checkSubBinding(outside, g, root, NAME), { code: 'grant_out_of_zone' });
  const collision = checkSubPolicyDocument(subPolicy());
  assert.throws(() => checkSubBinding(collision, g, root, NAME), { code: 'reserved_name' });
});

function checkSubPolicyDocument(raw) {
  return signSubPolicy(raw, alpha.keys.privateKey).document;
}

function registryWith(rootDocument, subs) {
  const root = { serial: rootDocument.serial, digest: 'a'.repeat(64), document: rootDocument };
  const subStates = rootDocument.delegations.map((grant) => {
    const match = subs.find((entry) => entry.document.grantSerial === grant.serial);
    const verified = match ? { document: match.document, digest: 'b'.repeat(64),
      signature: 'z'.repeat(88) } : null;
    return { grant, state: verified ? { high_water: match.document.serial } : null,
      active: verified, staged: null };
  });
  return buildRegistry({ root, subStates });
}

test('registry keeps root reserved answers, delegated answers and unpublished names apart', () => {
  const g = normalGrant(grant(), profiles, T0 - 10_000, T_END + 10_000);
  const reserved = { profile: VISITOR, name: 'booth.alpha.public.event.test', ttl: 10,
    startsAt: T0, endsAt: T_END, addresses: ['192.0.2.1'] };
  const root = rootPolicy(1, [g], [reserved]);
  const subDoc = signSubPolicy(subPolicy({ records: [
    { name: 'kiosk.alpha.public.event.test', ttl: 30, startsAt: T0, endsAt: T_END,
      addresses: ['192.0.2.70'] }] }), alpha.keys.privateKey).document;
  const registry = registryWith(root, [{ document: subDoc }]);
  const q = (name) => decideDelegated(registry, VISITOR, { name, type: 1, klass: 1 }, T0 + 1000);
  const rootAnswer = q('booth.alpha.public.event.test');
  assert.equal(rootAnswer.provenance.kind, 'root');
  assert.deepEqual(rootAnswer.addresses, ['192.0.2.1']);
  const delegated = q('kiosk.alpha.public.event.test');
  assert.equal(delegated.provenance.kind, 'delegated');
  assert.equal(delegated.provenance.grantSerial, 1);
  assert.equal(delegated.provenance.group, 'alpha');
  // A granted suffix with no published directory is "no authority to publish", not NXDOMAIN.
  const g2 = normalGrant(grant({ serial: 2, group: 'beta', publicKey: beta.spki,
    zones: ['beta.public.event.test'] }), profiles, T0 - 10_000, T_END + 10_000);
  const registry2 = registryWith(rootPolicy(1, [g, g2]), [{ document: subDoc }]);
  const unpublished = decideDelegated(registry2, VISITOR,
    { name: 'stand.beta.public.event.test', type: 1, klass: 1 }, T0 + 1000);
  assert.equal(unpublished.reason, 'delegation-unpublished');
  assert.equal(unpublished.rcode, 5);
  // Outside every suffix but inside the profile: genuinely not published (NXDOMAIN).
  const absent = decideDelegated(registry2, VISITOR,
    { name: 'stand.other.public.event.test', type: 1, klass: 1 }, T0 + 1000);
  assert.equal(absent.reason, 'name-unavailable');
  assert.equal(absent.rcode, 3);
});

test('prepared sub-directories stay NXDOMAIN until their window starts; expired grants are refused', () => {
  const g = normalGrant(grant(), profiles, T0 - 10_000, T_END + 10_000);
  const root = rootPolicy(1, [g]);
  const subDoc = signSubPolicy(subPolicy({
    notBefore: T0 + 5000, notAfter: T_END,
    records: [{ name: 'kiosk.alpha.public.event.test', ttl: 30,
      startsAt: T0 + 5000, endsAt: T_END, addresses: ['192.0.2.70'] }],
  }), alpha.keys.privateKey).document;
  const registry = registryWith(root, [{ document: subDoc }]);
  const ask = (at) => decideDelegated(registry, VISITOR,
    { name: 'kiosk.alpha.public.event.test', type: 1, klass: 1 }, at);
  assert.equal(ask(T0 + 1000).reason, 'sub-not-yet-valid');
  assert.equal(ask(T0 + 1000).rcode, 3);
  assert.deepEqual(ask(T0 + 6000).addresses, ['192.0.2.70']);
  const endedGrant = normalGrant(grant({ notAfter: T0 + 4000 }), profiles, T0 - 10_000, T_END + 10_000);
  const registryEnded = registryWith(rootPolicy(1, [endedGrant]), [{
    document: signSubPolicy(subPolicy({ notAfter: T0 + 3000,
      records: [{ name: 'kiosk.alpha.public.event.test', ttl: 30, startsAt: T0,
        endsAt: T0 + 3000, addresses: ['192.0.2.70'] }] }), alpha.keys.privateKey).document,
  }]);
  const expired = decideDelegated(registryEnded, VISITOR,
    { name: 'kiosk.alpha.public.event.test', type: 1, klass: 1 }, T0 + 4500);
  assert.equal(expired.reason, 'grant-expired');
  assert.equal(expired.rcode, 5);
});

// ----- end-to-end station lifecycle for shrink / revoke / renewal -----

function rootWith(serial, delegations, records = []) {
  return rootPolicy(serial, delegations, records);
}

function envelopeFor(station, raw, rootKey) {
  return signPolicy(raw, rootKey);
}

test('shrunk and revoked grants cannot be restored by late or higher sub revisions; other groups keep serving', (t) => {
  const y = lab(t, { started: false });
  const g1 = normalGrant(grant({ serial: 1, zones: ['alpha.public.event.test'] }),
    profiles, T0 - 10_000, T_END + 10_000);
  const g2 = normalGrant(grant({ serial: 2, group: 'beta', publicKey: beta.spki,
    zones: ['beta.public.event.test'] }), profiles, T0 - 10_000, T_END + 10_000);
  const root1 = rootWith(1, [g1, g2]);
  y.station.stage(envelopeFor(y.station, root1, y.keys.privateKey));
  y.station.activate({ serial: 1, expectedActive: null });

  const sub1 = signSubPolicy(subPolicy(), alpha.keys.privateKey);
  const subBeta = signSubPolicy(subPolicy({ group: 'beta', grantSerial: 2,
    records: [{ name: 'desk.beta.public.event.test', ttl: 30, startsAt: T0, endsAt: T_END,
      addresses: ['192.0.2.80'] }] }), beta.keys.privateKey);
  assert.equal(y.station.stageSub(sub1).existing, false);
  y.station.activateSub({ grantSerial: 1, serial: 1, expectedActive: null });
  y.station.stageSub(subBeta);
  y.station.activateSub({ grantSerial: 2, serial: 1, expectedActive: null });
  const alphaName = 'booth.alpha.public.event.test';
  const betaName = 'desk.beta.public.event.test';
  assert.deepEqual(y.station.resolve(VISITOR, { name: alphaName, type: 1, klass: 1 }, 'udp').addresses,
    ['192.0.2.64']);
  assert.deepEqual(y.station.resolve(VISITOR, { name: betaName, type: 1, klass: 1 }, 'udp').addresses,
    ['192.0.2.80']);

  // A higher-numbered sub revision prepared BEFORE the shrink, staged but not active.
  const prepared = signSubPolicy(subPolicy({ serial: 2, records: [
    { name: 'booth.alpha.public.event.test', ttl: 30, startsAt: T0, endsAt: T_END,
      addresses: ['192.0.2.66'] },
    { name: 'deep.alpha.public.event.test', ttl: 30, startsAt: T0, endsAt: T_END,
      addresses: ['192.0.2.67'] },
  ] }), alpha.keys.privateKey);
  y.station.stageSub(prepared);

  // Central shrinks alpha to a deeper sub-zone and keeps beta untouched.
  const g1Shrunk = normalGrant(grant({ serial: 1, publicKey: alpha.spki,
    zones: ['keep.alpha.public.event.test'] }), profiles, T0 - 10_000, T_END + 10_000);
  y.station.stage(envelopeFor(y.station, rootWith(2, [g1Shrunk, g2]), y.keys.privateKey));
  const cutover = y.station.activate({ serial: 2, expectedActive: 1 });
  assert.deepEqual(cutover.reconciled.map((entry) => entry.outcome).sort(),
    ['candidate-rejected', 'shrunk']);

  // The old name is no longer within any granted suffix: it cannot be answered,
  // and a late or higher-numbered sub revision cannot restore it.
  const afterShrink = y.station.resolve(VISITOR, { name: alphaName, type: 1, klass: 1 }, 'udp');
  assert.equal(afterShrink.rcode, 3);
  assert.equal(afterShrink.reason, 'name-unavailable');
  assert.equal(afterShrink.provenance, null);
  const shrinkExplain = y.station.explain({ profile: VISITOR, name: alphaName, type: 1 });
  assert.equal(shrinkExplain.publication.notPublished, true);
  assert.equal(shrinkExplain.selection.grants.length, 0);
  // The late, higher sub revision cannot be activated to reclaim the name.
  assert.throws(() => y.station.activateSub({ grantSerial: 1, serial: 2, expectedActive: null }),
    { code: 'not_staged' });
  assert.throws(() => y.station.stageSub(prepared), { code: 'grant_out_of_zone' });
  // Beta and the root-managed profile continue to answer.
  assert.deepEqual(y.station.resolve(VISITOR, { name: betaName, type: 1, klass: 1 }, 'udp').addresses,
    ['192.0.2.80']);

  // A fresh sub policy inside the reduced scope works.
  const renewed = signSubPolicy(subPolicy({ serial: 3, records: [
    { name: 'sign.keep.alpha.public.event.test', ttl: 30, startsAt: T0, endsAt: T_END,
      addresses: ['192.0.2.90'] }] }), alpha.keys.privateKey);
  y.station.stageSub(renewed);
  y.station.activateSub({ grantSerial: 1, serial: 3, expectedActive: null });
  assert.deepEqual(
    y.station.resolve(VISITOR, { name: 'sign.keep.alpha.public.event.test', type: 1, klass: 1 }, 'udp')
      .addresses, ['192.0.2.90']);

  // Central revokes alpha entirely; beta still serves.
  y.station.stage(envelopeFor(y.station, rootWith(3, [g2]), y.keys.privateKey));
  const revoke = y.station.activate({ serial: 3, expectedActive: 2 });
  assert.deepEqual(revoke.reconciled, [{ grantSerial: 1, outcome: 'revoked' }]);
  const revokedAnswer = y.station.resolve(VISITOR,
    { name: 'sign.keep.alpha.public.event.test', type: 1, klass: 1 }, 'udp');
  assert.equal(revokedAnswer.rcode, 3);
  assert.equal(revokedAnswer.reason, 'name-unavailable');
  assert.equal(revokedAnswer.provenance, null);
  assert.deepEqual(y.station.resolve(VISITOR, { name: betaName, type: 1, klass: 1 }, 'udp').addresses,
    ['192.0.2.80']);
  assert.deepEqual(y.station.audit().issues, []);
});

test('root reserved names survive every delegation change and explain reports provenance', (t) => {
  const y = lab(t, { started: false });
  const g1 = normalGrant(grant({ serial: 1 }), profiles, T0 - 10_000, T_END + 10_000);
  const reservedName = 'booth.alpha.public.event.test';
  const reserved = { profile: VISITOR, name: reservedName, ttl: 10, startsAt: T0, endsAt: T_END,
    addresses: ['192.0.2.7'] };
  y.station.stage(envelopeFor(y.station, rootWith(1, [g1], [reserved]), y.keys.privateKey));
  y.station.activate({ serial: 1, expectedActive: null });
  // The group cannot sign over the reserved name even though it lies in its suffix.
  assert.throws(() => y.station.stageSub(signSubPolicy(subPolicy(), alpha.keys.privateKey)),
    { code: 'reserved_name' });
  const rootAnswer = y.station.resolve(VISITOR, { name: reservedName, type: 1, klass: 1 }, 'udp');
  assert.equal(rootAnswer.provenance.kind, 'root');
  // After the grant is revoked outright, the root record still answers.
  y.station.stage(envelopeFor(y.station, rootWith(2, [], [reserved]), y.keys.privateKey));
  y.station.activate({ serial: 2, expectedActive: 1 });
  const stillRoot = y.station.resolve(VISITOR, { name: reservedName, type: 1, klass: 1 }, 'udp');
  assert.equal(stillRoot.rcode, 0);
  assert.equal(stillRoot.provenance.kind, 'root');
  const explanation = y.station.explain({ profile: VISITOR, name: reservedName, type: 1 });
  assert.equal(explanation.selection.reserved, true);
  assert.equal(explanation.provenance.kind, 'root');
  assert.equal(explanation.publication.noAuthority, false);
});
