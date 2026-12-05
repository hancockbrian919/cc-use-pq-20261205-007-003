import { createPublicKey } from 'node:crypto';
import { checkSubBinding, verifySubPolicy } from '../policy/delegation.js';
import { check, fields, integer, MAX_SERIAL } from '../policy/shape.js';
import { recordDelegationChange } from './repository.js';

function rootRow(q, serial) {
  return q.get('SELECT * FROM revisions WHERE serial = ?', serial);
}

export function activeRootDocument(q, identity) {
  const state = q.station();
  if (state.active === null) {
    return null;
  }
  const row = rootRow(q, state.active);
  check(row, 'revision_missing', 'Active root revision is missing');
  return { serial: state.active, digest: row.digest, document: JSON.parse(row.signed).document };
}

function grantIn(rootDocument, grantSerial) {
  const grant = rootDocument.document.delegations.find((entry) => entry.serial === grantSerial);
  check(grant, 'unknown_grant', 'The active root policy carries no such delegation grant');
  return grant;
}

function publicKeyFromGrant(grant) {
  return createPublicKey({
    format: 'der', type: 'spki', key: Buffer.from(grant.publicKey, 'base64'),
  });
}

function bumpGeneration(q) {
  q.run('UPDATE station SET sub_generation = sub_generation + 1 WHERE singleton = 1');
}

function subRow(q, grantSerial, serial) {
  return q.get('SELECT * FROM sub_revisions WHERE grant_serial = ? AND serial = ?', grantSerial, serial);
}

function storedSub(q, grantSerial, serial, key) {
  if (serial === null) {
    return null;
  }
  const row = subRow(q, grantSerial, serial);
  check(row, 'sub_revision_missing', 'Registered delegated revision is missing');
  const envelope = JSON.parse(row.signed);
  const verified = verifySubPolicy(envelope, key);
  check(verified.digest === row.digest && verified.document.serial === serial,
    'sub_revision_integrity', 'Stored delegated policy differs from its pinned digest');
  return { ...verified, stagedAt: row.staged_at };
}

// Persist the grant set carried by every newly staged/activated root revision,
// so delegation history stays explainable after a later shrink.
export function snapshotGrants(q, rootSerial, rootDocument, at) {
  const existing = q.all('SELECT grant_serial FROM grants WHERE root_serial = ?', rootSerial);
  if (existing.length) {
    return;
  }
  for (const grant of rootDocument.delegations) {
    q.run(`INSERT INTO grants(root_serial, grant_serial, "group", profile, public_key,
      key_fingerprint, zones, not_before, not_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    rootSerial, grant.serial, grant.group, grant.profile, grant.publicKey,
    grant.keyFingerprint, JSON.stringify(grant.zones), grant.notBefore, grant.notAfter);
  }
}

// Re-bind every live sub-policy to the root policy now in force. A sub whose
// grant vanished or shrank is taken out of service; a later or higher-numbered
// sub revision can never restore authority the root has reclaimed.
export function reconcileDelegations(q, identity, rootDocument, at, options = {}) {
  const rootSerial = rootDocument.serial;
  const results = [];
  const states = q.all('SELECT * FROM sub_state');
  let touched = false;
  for (const state of states) {
    const grant = rootDocument.document.delegations.find((entry) => entry.serial === state.grant_serial);
    if (!grant) {
      if (state.active !== null || state.staged !== null) {
        q.run('UPDATE sub_state SET active = NULL, staged = NULL, last_change = ? WHERE grant_serial = ?',
          at, state.grant_serial);
        touched = true;
        recordDelegationChange(q, at, 'delegation-revoked', rootSerial, state.grant_serial,
          state.active, state.active, { reason: options.reason ?? 'grant-removed' });
        results.push({ grantSerial: state.grant_serial, outcome: 'revoked' });
      }
      continue;
    }
    const key = publicKeyFromGrant(grant);
    for (const pointer of ['active', 'staged']) {
      const serial = state[pointer];
      if (serial === null) {
        continue;
      }
      const verified = storedSub(q, state.grant_serial, serial, key);
      try {
        checkSubBinding(verified.document, grant, rootDocument.document, identity.name);
        check(verified.document.notAfter > at, 'grant_out_of_window', 'Delegated policy no longer fits its grant');
      } catch (error) {
        touched = true;
        if (pointer === 'active') {
          q.run('UPDATE sub_state SET active = NULL, staged = NULL, last_change = ? WHERE grant_serial = ?',
            at, state.grant_serial);
          recordDelegationChange(q, at, 'delegation-shrunk', rootSerial, state.grant_serial,
            serial, serial, { reason: error.code });
          results.push({ grantSerial: state.grant_serial, outcome: 'shrunk', reason: error.code });
        } else {
          q.run('UPDATE sub_state SET staged = NULL, last_change = ? WHERE grant_serial = ?',
            at, state.grant_serial);
          recordDelegationChange(q, at, 'delegation-candidate-rejected', rootSerial, state.grant_serial,
            serial, null, { reason: error.code });
          results.push({ grantSerial: state.grant_serial, outcome: 'candidate-rejected', reason: error.code });
        }
      }
    }
  }
  if (touched) {
    bumpGeneration(q);
  }
  return results;
}

function requireRoot(q, identity) {
  const root = activeRootDocument(q, identity);
  check(root, 'policy_unavailable', 'Activate a root policy before handling delegated policies');
  return root;
}

export function stageSub(q, identity, envelope, now) {
  return q.write(() => {
    check(now >= q.station().last_change, 'clock_regression', 'Time precedes the last policy change');
    const root = requireRoot(q, identity);
    const grantSerial = integer(envelope?.document?.grantSerial, 1, MAX_SERIAL, 'grant serial');
    const grant = grantIn(root, grantSerial);
    check(now < grant.notAfter, 'grant_expired', 'Cannot stage under an expired delegation grant');
    const key = publicKeyFromGrant(grant);
    const verified = verifySubPolicy(envelope, key);
    const { document, digest } = verified;
    check(document.station === identity.name, 'wrong_station', 'Delegated policy belongs to another station');
    check(document.group === grant.group, 'grant_group_mismatch', 'Delegated group does not match its grant');
    checkSubBinding(document, grant, root.document, identity.name);
    check(now < document.notAfter, 'policy_expired', 'Cannot stage an expired delegated policy');
    const prior = subRow(q, grantSerial, document.serial);
    const state = q.get('SELECT * FROM sub_state WHERE grant_serial = ?', grantSerial);
    if (prior) {
      check(prior.digest === digest, 'serial_conflict', 'Serial already belongs to another delegated policy');
      return { grantSerial, serial: document.serial, digest, existing: true,
        staged: state?.staged === document.serial };
    }
    if (!state) {
      q.run('INSERT INTO sub_state(grant_serial) VALUES (?)', grantSerial);
    }
    const current = q.get('SELECT * FROM sub_state WHERE grant_serial = ?', grantSerial);
    check(document.serial > current.high_water, 'serial_regression',
      'Delegated policy is below the accepted serial watermark');
    q.run('INSERT INTO sub_revisions(grant_serial, serial, digest, signed, staged_at) VALUES (?, ?, ?, ?, ?)',
      grantSerial, document.serial, digest, JSON.stringify({ document, signature: verified.signature }), now);
    q.run('UPDATE sub_state SET staged = ?, high_water = ?, last_change = ? WHERE grant_serial = ?',
      document.serial, document.serial, now, grantSerial);
    bumpGeneration(q);
    recordDelegationChange(q, now, 'sub-staged', root.serial, grantSerial, document.serial,
      current.staged, { digest });
    return { grantSerial, serial: document.serial, digest, existing: false, staged: true };
  });
}

export function activateSub(q, identity, options, now) {
  fields(options, ['grantSerial', 'serial', 'expectedActive'], 'delegated activation');
  const grantSerial = integer(options.grantSerial, 1, MAX_SERIAL, 'grant serial');
  const serial = integer(options.serial, 1, MAX_SERIAL, 'serial');
  const expected = options.expectedActive === null ? null
    : integer(options.expectedActive, 1, MAX_SERIAL, 'expectedActive');
  return q.write(() => {
    check(now >= q.station().last_change, 'clock_regression', 'Time precedes the last policy change');
    const root = requireRoot(q, identity);
    const grant = grantIn(root, grantSerial);
    const key = publicKeyFromGrant(grant);
    const state = q.get('SELECT * FROM sub_state WHERE grant_serial = ?', grantSerial);
    check(state, 'unknown_grant', 'No delegated policy has been staged for this grant');
    if (state.active === serial) {
      const verified = storedSub(q, grantSerial, serial, key);
      checkSubBinding(verified.document, grant, root.document, identity.name);
      return { grantSerial, serial, digest: verified.digest, replay: true };
    }
    check(state.active === expected, 'active_changed', 'Active delegated policy changed');
    check(state.staged === serial, 'not_staged', 'Delegated policy is not the current staged revision');
    const verified = storedSub(q, grantSerial, serial, key);
    checkSubBinding(verified.document, grant, root.document, identity.name);
    check(verified.document.notBefore <= now && now < verified.document.notAfter,
      'activation_window', 'Delegated policy is outside its effective window');
    check(now >= grant.notBefore && now < grant.notAfter, 'activation_window',
      'Delegation grant is outside its effective window');
    q.run('UPDATE sub_state SET active = ?, staged = NULL, last_change = ? WHERE grant_serial = ?',
      serial, now, grantSerial);
    bumpGeneration(q);
    recordDelegationChange(q, now, 'sub-activated', root.serial, grantSerial, serial, state.active,
      { digest: verified.digest });
    return { grantSerial, serial, digest: verified.digest, replay: false };
  });
}

export function withdrawSub(q, identity, options, now) {
  fields(options, ['grantSerial', 'serial', 'reason'], 'delegated withdrawal');
  const grantSerial = integer(options.grantSerial, 1, MAX_SERIAL, 'grant serial');
  const serial = integer(options.serial, 1, MAX_SERIAL, 'serial');
  check(['operator-stop', 'event-ended', 'configuration-error'].includes(options.reason),
    'invalid_reason', 'Choose a supported withdrawal reason');
  return q.write(() => {
    check(now >= q.station().last_change, 'clock_regression', 'Time precedes the last policy change');
    const root = requireRoot(q, identity);
    const state = q.get('SELECT * FROM sub_state WHERE grant_serial = ?', grantSerial);
    check(state, 'unknown_grant', 'No delegated policy exists for this grant');
    if (state.active !== serial) {
      const last = q.get(`SELECT details FROM delegation_changes WHERE grant_serial = ?
        AND operation = 'sub-withdrawn' ORDER BY id DESC LIMIT 1`, grantSerial);
      check(state.active === null && last && JSON.parse(last.details).reason === options.reason,
        'active_changed', 'Requested delegated revision is not active');
      return { grantSerial, serial, replay: true };
    }
    q.run('UPDATE sub_state SET active = NULL, last_change = ? WHERE grant_serial = ?', now, grantSerial);
    bumpGeneration(q);
    recordDelegationChange(q, now, 'sub-withdrawn', root.serial, grantSerial, serial, serial,
      { reason: options.reason });
    return { grantSerial, serial, replay: false };
  });
}

export function expireSubs(q, identity, rootDocument, now) {
  return q.write(() => {
    let changed = false;
    for (const state of q.all('SELECT * FROM sub_state WHERE active IS NOT NULL')) {
      const grant = rootDocument.document.delegations.find((entry) => entry.serial === state.grant_serial);
      if (!grant) {
        continue; // handled by reconciliation when the root policy is replaced
      }
      const verified = storedSub(q, state.grant_serial, state.active, publicKeyFromGrant(grant));
      const grantEnded = now >= grant.notAfter;
      const subEnded = now >= verified.document.notAfter;
      if (grantEnded || subEnded) {
        q.run('UPDATE sub_state SET active = NULL, staged = NULL, last_change = ? WHERE grant_serial = ?',
          now, state.grant_serial);
        bumpGeneration(q);
        recordDelegationChange(q, now, grantEnded ? 'delegation-expired' : 'sub-expired',
          rootDocument.serial, state.grant_serial, state.active, state.active,
          { grantEnded, subEnded });
        changed = true;
      }
    }
    return changed;
  });
}

// Full per-grant state so the resolver can tell "not published yet" apart
// from "no longer authorized to publish".
export function loadSubStates(q, identity, rootDocument) {
  const result = [];
  for (const grant of rootDocument.document.delegations) {
    const state = q.get('SELECT * FROM sub_state WHERE grant_serial = ?', grant.serial);
    const key = publicKeyFromGrant(grant);
    let active = null;
    let staged = null;
    if (state) {
      if (state.active !== null) {
        const verified = storedSub(q, grant.serial, state.active, key);
        try {
          checkSubBinding(verified.document, grant, rootDocument.document, identity.name);
          active = verified;
        } catch {
          active = null;
        }
      }
      if (state.staged !== null) {
        const verified = storedSub(q, grant.serial, state.staged, key);
        try {
          checkSubBinding(verified.document, grant, rootDocument.document, identity.name);
          staged = verified;
        } catch {
          staged = null;
        }
      }
    }
    result.push({ grant, state: state ?? null, active, staged });
  }
  return result;
}

export function subStatus(q, identity, now) {
  return q.read(() => {
    const root = activeRootDocument(q, identity);
    if (!root) {
      return { rootSerial: null, grants: [] };
    }
    const grants = root.document.delegations.map((grant) => {
      const state = q.get('SELECT * FROM sub_state WHERE grant_serial = ?', grant.serial);
      const key = publicKeyFromGrant(grant);
      const active = state && storedSub(q, grant.serial, state.active, key);
      const staged = state && storedSub(q, grant.serial, state.staged, key);
      return {
        grantSerial: grant.serial, group: grant.group, profile: grant.profile, zones: grant.zones,
        keyFingerprint: grant.keyFingerprint,
        grantWindow: { startsAt: grant.notBefore, endsAt: grant.notAfter },
        grantStatus: now < grant.notBefore ? 'not-yet-valid'
          : now >= grant.notAfter ? 'expired' : 'current',
        highWater: state?.high_water ?? 0,
        active: active && { serial: active.document.serial, digest: active.digest,
          window: { startsAt: active.document.notBefore, endsAt: active.document.notAfter } },
        staged: staged && { serial: staged.document.serial, digest: staged.digest,
          window: { startsAt: staged.document.notBefore, endsAt: staged.document.notAfter } },
      };
    });
    return { rootSerial: root.serial, rootDigest: root.digest, evaluatedAt: now, grants };
  });
}

export function describeSubRevision(q, identity, grantSerialValue, serialValue, now) {
  return q.read(() => {
    const root = activeRootDocument(q, identity);
    check(root, 'policy_unavailable', 'Activate a root policy before inspecting delegations');
    const grantSerial = integer(grantSerialValue, 1, MAX_SERIAL, 'grant serial');
    let grant = root.document.delegations.find((entry) => entry.serial === grantSerial);
    let current = Boolean(grant);
    if (!grant) {
      // The grant may have been shrunk or revoked; reconstruct it from snapshots.
      const snapshot = q.get(`SELECT * FROM grants WHERE grant_serial = ?
        ORDER BY root_serial DESC LIMIT 1`, grantSerial);
      check(snapshot, 'unknown_grant', 'No delegation grant with that serial was ever issued');
      grant = {
        serial: snapshot.grant_serial, group: snapshot.group, profile: snapshot.profile,
        publicKey: snapshot.public_key, keyFingerprint: snapshot.key_fingerprint,
        zones: JSON.parse(snapshot.zones),
        notBefore: snapshot.not_before, notAfter: snapshot.not_after,
      };
    }
    const key = publicKeyFromGrant(grant);
    const serial = integer(serialValue, 1, MAX_SERIAL, 'serial');
    const verified = storedSub(q, grant.serial, serial, key);
    const state = q.get('SELECT * FROM sub_state WHERE grant_serial = ?', grant.serial);
    const lifecycle = !current ? 'historical'
      : state?.active === serial ? 'active'
        : state?.staged === serial ? 'staged' : 'historical';
    const activities = q.all(`SELECT operation, at, root_serial AS rootSerial FROM delegation_changes
      WHERE grant_serial = ? AND sub_serial = ? ORDER BY id`, grant.serial, serial)
      .map((row) => ({ operation: row.operation, at: row.at, rootSerial: row.rootSerial }));
    return {
      station: identity.name, grantSerial: grant.serial, group: grant.group, profile: grant.profile,
      grantInForce: current,
      serial, digest: verified.digest, lifecycle,
      window: { startsAt: verified.document.notBefore, endsAt: verified.document.notAfter },
      eligibleNow: lifecycle === 'active' && verified.document.notBefore <= now
        && now < verified.document.notAfter && now >= grant.notBefore && now < grant.notAfter,
      activities,
    };
  });
}
