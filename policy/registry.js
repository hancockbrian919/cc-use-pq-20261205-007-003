import { inZone } from './shape.js';

function reject(reason, rcode, authoritative = false, provenance = null) {
  return { reason, rcode, authoritative, addresses: [], ttl: 0, provenance };
}

// Build the query-time view from the active root policy and the per-grant
// sub-policy state admitted under the grants it currently carries.
export function buildRegistry({ root, subStates }) {
  const profiles = new Map();
  for (const profile of root.document.profiles) {
    profiles.set(profile.id, { zones: profile.zones, rootRecords: new Map(), grants: new Map() });
  }
  for (const record of root.document.records) {
    profiles.get(record.profile).rootRecords.set(record.name, record);
  }
  const grants = new Map();
  for (const grant of root.document.delegations) {
    grants.set(grant.serial, grant);
    const profile = profiles.get(grant.profile);
    for (const zone of grant.zones) {
      profile.grants.set(zone, grant);
    }
  }
  const delegated = new Map();
  for (const item of subStates) {
    const grant = grants.get(item.grant.serial);
    if (!grant) {
      continue;
    }
    const active = item.active;
    const records = new Map(active ? active.document.records.map((record) => [record.name, record]) : []);
    delegated.set(grant.serial, {
      grant,
      sub: active?.document ?? null,
      digest: active?.digest ?? null,
      signature: active?.signature ?? null,
      records,
      staged: item.staged ? {
        serial: item.staged.document.serial, digest: item.staged.digest,
        notBefore: item.staged.document.notBefore, notAfter: item.staged.document.notAfter,
      } : null,
      hasHistory: (item.state?.high_water ?? 0) > 0,
    });
  }
  return {
    serial: root.document.serial,
    rootDigest: root.digest,
    window: { notBefore: root.document.notBefore, notAfter: root.document.notAfter },
    until: root.document.notAfter,
    profiles,
    delegated,
    grants,
  };
}

function grantForName(profile, name) {
  let matched = null;
  for (const [zone, grant] of profile.grants) {
    if (inZone(name, zone) && (!matched || zone.length > matched.zone.length)) {
      matched = { zone, grant };
    }
  }
  return matched;
}

export function decideDelegated(registry, profileId, question, now) {
  if (!registry || now >= registry.until) {
    return reject('policy-unavailable', 2);
  }
  const profile = registry.profiles.get(profileId);
  if (!profile) {
    return reject('profile-disabled', 5);
  }
  if (!profile.zones.some((zone) => inZone(question.name, zone))) {
    return reject('out-of-zone', 5);
  }
  if (question.klass !== 1) {
    return reject('unsupported-class', 5);
  }
  // Root-managed names always win and never share the fate of a delegation.
  const rootRecord = profile.rootRecords.get(question.name);
  if (rootRecord) {
    if (rootRecord.startsAt > now || rootRecord.endsAt <= now) {
      return reject('name-unavailable', 3, true, {
        kind: 'root', rootSerial: registry.serial, rootDigest: registry.rootDigest,
      });
    }
    if (question.type !== 1) {
      return reject('type-unavailable', 0, true, {
        kind: 'root', rootSerial: registry.serial, rootDigest: registry.rootDigest,
      });
    }
    const ttl = Math.min(rootRecord.ttl, Math.floor((rootRecord.endsAt - now) / 1000),
      Math.floor((registry.until - now) / 1000));
    return { reason: 'answer', rcode: 0, authoritative: true, addresses: [...rootRecord.addresses], ttl,
      provenance: { kind: 'root', rootSerial: registry.serial, rootDigest: registry.rootDigest } };
  }
  const located = grantForName(profile, question.name);
  if (!located) {
    // Inside an authorized profile suffix, but no grant covers this name and
    // the root holds no record: the name is simply not published anywhere.
    return reject('name-unavailable', 3, true, null);
  }
  const { zone, grant } = located;
  const grantBase = {
    kind: 'delegated', zone, grantSerial: grant.serial, group: grant.group,
    keyFingerprint: grant.keyFingerprint, rootSerial: registry.serial, rootDigest: registry.rootDigest,
  };
  if (now < grant.notBefore) {
    // A grant may be published inside an active root policy before its window.
    return reject('grant-not-yet-valid', 3, true, grantBase);
  }
  if (now >= grant.notAfter) {
    return reject('grant-expired', 5, false, grantBase);
  }
  const entry = registry.delegated.get(grant.serial);
  if (!entry || !entry.sub) {
    // A prepared candidate means the group is about to publish (NXDOMAIN);
    // a withdrawn/lost directory with no replacement means authority is parked (REFUSED).
    if (entry?.staged && now < entry.staged.notAfter) {
      return reject('sub-not-yet-valid', 3, true, { ...grantBase, staged: entry.staged });
    }
    return reject(entry?.hasHistory ? 'delegation-inactive' : 'delegation-unpublished',
      5, false, grantBase);
  }
  const provenance = {
    ...grantBase, subSerial: entry.sub.serial, subDigest: entry.digest,
    subWindow: { startsAt: entry.sub.notBefore, endsAt: entry.sub.notAfter },
  };
  if (now < entry.sub.notBefore) {
    // Prepared but not yet answering: distinguish staging from lost authority.
    return reject('sub-not-yet-valid', 3, true, provenance);
  }
  if (now >= entry.sub.notAfter) {
    return reject('sub-expired', 5, false, provenance);
  }
  const record = entry.records.get(question.name);
  if (!record || record.startsAt > now || record.endsAt <= now) {
    return reject('name-unavailable', 3, true, provenance);
  }
  if (question.type !== 1) {
    return reject('type-unavailable', 0, true, provenance);
  }
  const ttl = Math.min(record.ttl, Math.floor((record.endsAt - now) / 1000),
    Math.floor((grant.notAfter - now) / 1000),
    Math.floor((entry.sub.notAfter - now) / 1000),
    Math.floor((registry.until - now) / 1000));
  return { reason: 'answer', rcode: 0, authoritative: true, addresses: [...record.addresses], ttl,
    provenance };
}

export function explainScope(registry, profileId, name) {
  const profile = registry?.profiles.get(profileId);
  if (!profile) {
    return { matchedZones: [], grants: [], reserved: false, rootRecord: false };
  }
  const matchedZones = profile.zones.filter((zone) => inZone(name, zone));
  const grants = [...registry.grants.values()]
    .filter((grant) => grant.profile === profileId && grant.zones.some((zone) => inZone(name, zone)))
    .map((grant) => {
      const entry = registry.delegated.get(grant.serial);
      return {
        serial: grant.serial, group: grant.group, zones: grant.zones,
        keyFingerprint: grant.keyFingerprint,
        window: { startsAt: grant.notBefore, endsAt: grant.notAfter },
        activeSubSerial: entry?.sub?.serial ?? null,
        stagedSubSerial: entry?.staged?.serial ?? null,
        hasHistory: entry?.hasHistory ?? false,
      };
    });
  return {
    matchedZones,
    grants,
    reserved: profile.rootRecords.has(name),
    rootRecord: profile.rootRecords.has(name),
  };
}
