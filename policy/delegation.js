import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import {
  check, fields, fixedBase64, hostname, id, integer, inZone, ipv4, items,
  MAX_SERIAL, sortedUnique, timestamp,
} from './shape.js';

const DELEGATED_DOMAIN = 'exhibit-station.delegated.v1';
const MINUTE = 60_000;
const MAX_WINDOW = 14 * 24 * 60 * MINUTE;
export const PROTECTED_ZONE = 'event.test';
export const MAX_DELEGATIONS = 16;
export const MAX_SUB_RECORDS = 1024;

export function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function zonesOverlap(left, right) {
  return inZone(left, right) || inZone(right, left);
}

function ed25519Public(value, place) {
  check(typeof value === 'string', 'invalid_key', `${place} must carry a base64 SPKI Ed25519 key`);
  let key;
  try {
    key = createPublicKey({ format: 'der', type: 'spki', key: Buffer.from(value, 'base64') });
  } catch {
    throw new PolicyErrorLike('invalid_key', `${place} is not a valid SPKI public key`);
  }
  check(key.asymmetricKeyType === 'ed25519' && key.type === 'public',
    'invalid_key', `${place} must be an Ed25519 public key`);
  const der = key.export({ format: 'der', type: 'spki' });
  return { key, der, encoded: der.toString('base64'), fingerprint: sha256(der) };
}

class PolicyErrorLike extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function windowBounds(raw, rootNotBefore, rootNotAfter, place) {
  const notBefore = timestamp(raw.notBefore, `${place} notBefore`);
  const notAfter = timestamp(raw.notAfter, `${place} notAfter`);
  check(notAfter > notBefore && notAfter - notBefore <= MAX_WINDOW, 'invalid_window',
    `${place} window is invalid or longer than fourteen days`);
  check(notBefore >= rootNotBefore && notAfter <= rootNotAfter, 'grant_out_of_window',
    `${place} window must stay inside the root policy window`);
  return { notBefore, notAfter };
}

// A delegation is the central, bounded grant carried inside a signed root policy.
export function normalGrant(raw, profiles, rootNotBefore, rootNotAfter) {
  const required = ['serial', 'group', 'profile', 'zones', 'publicKey', 'notBefore', 'notAfter'];
  check(raw !== null && typeof raw === 'object' && !Array.isArray(raw)
    && required.every((key) => Object.hasOwn(raw, key))
    && Object.keys(raw).every((key) => required.includes(key) || key === 'keyFingerprint'),
  'invalid_shape', `delegation needs fields ${required.join(', ')}`);
  const serial = integer(raw.serial, 1, MAX_SERIAL, 'grant serial');
  const group = id(raw.group, 'group');
  const profile = id(raw.profile, 'delegation profile');
  const owner = profiles.find((entry) => entry.id === profile);
  check(owner, 'unknown_profile', 'Delegation profile is not declared by the root policy');
  const zones = sortedUnique(items(raw.zones, 12, 'delegation zones').map((zone) => {
    const name = hostname(zone, 'delegation zone');
    check(inZone(name, PROTECTED_ZONE), 'invalid_zone', 'Delegated suffixes belong to event.test');
    check(owner.zones.some((rootZone) => inZone(name, rootZone)), 'grant_out_of_profile',
      'Delegated suffix must stay inside its profile suffixes');
    return name;
  }), (zone) => zone, 'delegation zones');
  check(zones.length > 0, 'empty_zones', 'A delegation needs at least one suffix');
  const material = ed25519Public(raw.publicKey, 'delegation publicKey');
  check(raw.keyFingerprint === undefined || raw.keyFingerprint === material.fingerprint,
    'invalid_key', 'Delegation key fingerprint does not match its public key');
  const { notBefore, notAfter } = windowBounds(raw, rootNotBefore, rootNotAfter, 'delegation');
  return {
    serial, group, profile, zones,
    publicKey: material.encoded, keyFingerprint: material.fingerprint, notBefore, notAfter,
  };
}

export function normalizeDelegations(raw, profiles, rootNotBefore, rootNotAfter) {
  const list = raw === undefined ? [] : items(raw, MAX_DELEGATIONS, 'delegations')
    .map((entry) => normalGrant(entry, profiles, rootNotBefore, rootNotAfter));
  const delegations = sortedUnique(list, (entry) => entry.serial, 'delegation serials');
  // A shared entrance may not be promised to two grants inside the same partition.
  for (let i = 0; i < delegations.length; i += 1) {
    for (let j = i + 1; j < delegations.length; j += 1) {
      if (delegations[i].profile !== delegations[j].profile) {
        continue;
      }
      const clash = delegations[i].zones.some((zone) =>
        delegations[j].zones.some((other) => zonesOverlap(zone, other)));
      check(!clash, 'delegation_overlap',
        'Delegated suffixes inside one profile must not overlap');
    }
  }
  return delegations;
}

function subRecord(raw, notBefore, notAfter) {
  fields(raw, ['name', 'ttl', 'startsAt', 'endsAt', 'addresses'], 'delegated record');
  const startsAt = timestamp(raw.startsAt, 'record startsAt');
  const endsAt = timestamp(raw.endsAt, 'record endsAt');
  check(endsAt > startsAt, 'invalid_window', 'Record window must be positive');
  check(startsAt >= notBefore && endsAt <= notAfter, 'record_out_of_window',
    'Record window must stay inside the delegated policy window');
  const addresses = sortedUnique(items(raw.addresses, 24, 'addresses').map(ipv4),
    (address) => address, 'addresses');
  check(addresses.length > 0, 'empty_addresses', 'An address record requires IPv4 addresses');
  return { name: hostname(raw.name, 'record name'), ttl: integer(raw.ttl, 1, 300, 'record ttl'),
    startsAt, endsAt, addresses };
}

// The document a group signs on its own, pinned to one grant issued by the root.
export function normalSubPolicy(raw) {
  fields(raw, ['version', 'station', 'group', 'grantSerial', 'serial',
    'notBefore', 'notAfter', 'records'], 'delegated policy');
  check(raw.version === 1, 'invalid_version', 'Expected delegated policy format 1');
  const station = id(raw.station, 'station');
  const group = id(raw.group, 'group');
  const grantSerial = integer(raw.grantSerial, 1, MAX_SERIAL, 'grant serial');
  const serial = integer(raw.serial, 1, MAX_SERIAL, 'delegated serial');
  const notBefore = timestamp(raw.notBefore, 'notBefore');
  const notAfter = timestamp(raw.notAfter, 'notAfter');
  check(notAfter > notBefore && notAfter - notBefore <= MAX_WINDOW, 'invalid_window',
    'Delegated policy window is invalid or longer than fourteen days');
  const records = sortedUnique(items(raw.records, MAX_SUB_RECORDS, 'records')
    .map((entry) => subRecord(entry, notBefore, notAfter)),
  (entry) => entry.name, 'delegated record names');
  return { version: 1, station, group, grantSerial, serial, notBefore, notAfter, records };
}

function subBytes(document) {
  return Buffer.from(JSON.stringify([DELEGATED_DOMAIN, document]));
}

function keyType(key, type) {
  check(key?.asymmetricKeyType === 'ed25519' && key?.type === type,
    'invalid_key', `Delegation key must be an Ed25519 ${type} key`);
}

export function signSubPolicy(raw, key) {
  keyType(key, 'private');
  const document = normalSubPolicy(raw);
  return { document, signature: sign(null, subBytes(document), key).toString('base64') };
}

export function verifySubPolicy(envelope, key) {
  keyType(key, 'public');
  fields(envelope, ['document', 'signature'], 'signed delegated policy');
  const document = normalSubPolicy(envelope.document);
  const signature = fixedBase64(envelope.signature, 64, 'signature');
  check(verify(null, subBytes(document), key, signature), 'bad_signature',
    'Delegated policy signature failed verification');
  return { document, signature: envelope.signature, digest: sha256(subBytes(document)) };
}

// Binding check against the grant carried by the root policy currently in force.
export function checkSubBinding(document, grant, rootDocument, stationName) {
  check(document.station === stationName, 'wrong_station',
    'Delegated policy belongs to another station');
  check(document.group === grant.group, 'grant_group_mismatch',
    'Delegated policy group does not match its grant');
  check(document.grantSerial === grant.serial, 'grant_serial_mismatch',
    'Delegated policy is pinned to another grant');
  check(document.notBefore >= grant.notBefore && document.notAfter <= grant.notAfter,
    'grant_out_of_window', 'Delegated policy window must stay inside its grant window');
  check(document.notBefore >= rootDocument.notBefore && document.notAfter <= rootDocument.notAfter,
    'grant_out_of_window', 'Delegated policy window must stay inside the root policy window');
  const reserved = new Set(rootDocument.records
    .filter((record) => record.profile === grant.profile)
    .map((record) => record.name));
  for (const record of document.records) {
    check(grant.zones.some((zone) => inZone(record.name, zone)), 'grant_out_of_zone',
      `Record ${record.name} is outside the suffixes currently granted`);
    check(!reserved.has(record.name), 'reserved_name',
      `Record ${record.name} is managed by the root policy and cannot be delegated`);
  }
}
