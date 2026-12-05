import { createPublicKey } from 'node:crypto';
import { verifyPolicy } from '../policy/document.js';
import { verifySubPolicy } from '../policy/delegation.js';

function stateIssues(projected, row, issues) {
  if (row.high_water !== projected.highWater) {
    issues.add('watermark-differs');
  }
  if (row.active !== projected.active || row.staged !== projected.staged) {
    issues.add('pointers-differ');
  }
  if (row.last_change !== projected.lastChange) {
    issues.add('last-change-differs');
  }
}

function verifiedRows(q, identity, issues) {
  const results = new Map();
  for (const row of q.all('SELECT * FROM revisions ORDER BY serial')) {
    try {
      const policy = verifyPolicy(JSON.parse(row.signed), identity.key, identity.name);
      if (policy.document.serial !== row.serial || policy.digest !== row.digest) {
        issues.add('revision-digest');
      }
      results.set(row.serial, { ...policy, stagedAt: row.staged_at });
    } catch {
      issues.add('revision-signature');
    }
  }
  return results;
}

function applyEvent(event, found, projected, issues) {
  if (!found) {
    issues.add('orphan-event');
    return;
  }
  if (event.at < projected.lastChange) {
    issues.add('event-order');
  }
  try {
    const details = JSON.parse(event.details);
    if (event.operation === 'staged') {
      if (event.serial <= projected.highWater || event.prior_serial !== projected.staged ||
          details.digest !== found.digest || event.at !== found.stagedAt ||
          event.at >= found.document.notAfter) {
        issues.add('stage-event');
      }
      projected.highWater = event.serial;
      projected.staged = event.serial;
      projected.seen.add(event.serial);
    } else if (event.operation === 'activated') {
      if (projected.staged !== event.serial || event.prior_serial !== projected.active ||
          details.digest !== found.digest ||
          event.at < found.document.notBefore || event.at >= found.document.notAfter) {
        issues.add('activate-event');
      }
      projected.active = event.serial;
      projected.staged = null;
    } else if (event.operation === 'withdrawn' || event.operation === 'expired') {
      if (projected.active !== event.serial || event.prior_serial !== event.serial) {
        issues.add('close-event');
      }
      if (event.operation === 'expired' &&
        (event.at < found.document.notAfter || details.endedAt !== found.document.notAfter)) {
        issues.add('expiry-event');
      }
      projected.active = null;
    } else {
      issues.add('unknown-event');
    }
  } catch {
    issues.add('invalid-event');
  }
  projected.lastChange = event.at;
}

function grantKey(grant) {
  return createPublicKey({ format: 'der', type: 'spki', key: Buffer.from(grant.public_key, 'base64') });
}

function inspectDelegations(q, revisions, issues) {
  // Every persisted grant snapshot must match the signed root revision it came from.
  for (const row of q.all('SELECT * FROM grants ORDER BY root_serial, grant_serial')) {
    const found = revisions.get(row.root_serial);
    if (!found) {
      issues.add('grant-orphan');
      continue;
    }
    const grant = found.document.delegations.find((entry) => entry.serial === row.grant_serial);
    if (!grant || grant.group !== row.group || grant.profile !== row.profile
      || grant.keyFingerprint !== row.key_fingerprint
      || JSON.stringify(grant.zones) !== row.zones
    || grant.notBefore !== row.not_before || grant.notAfter !== row.not_after) {
      issues.add('grant-snapshot');
    }
  }
  // Sub-policies must verify under the key of the grant they are pinned to,
  // and their pointers/watermarks must be internally consistent.
  for (const state of q.all('SELECT * FROM sub_state')) {
    const grantRows = q.all('SELECT * FROM grants WHERE grant_serial = ?', state.grant_serial);
    if (!grantRows.length) {
      issues.add('sub-state-orphan');
      continue;
    }
    const latest = grantRows.at(-1);
    const key = grantKey(latest);
    const stored = q.all('SELECT * FROM sub_revisions WHERE grant_serial = ?', state.grant_serial);
    let highWater = 0;
    for (const row of stored) {
      try {
        const policy = verifySubPolicy(JSON.parse(row.signed), key);
        if (policy.document.serial !== row.serial || policy.digest !== row.digest) {
          issues.add('sub-digest');
        }
      } catch {
        issues.add('sub-signature');
      }
      highWater = Math.max(highWater, row.serial);
    }
    if (highWater !== state.high_water) {
      issues.add('sub-watermark');
    }
    for (const pointer of [state.active, state.staged]) {
      if (pointer !== null && !stored.some((row) => row.serial === pointer)) {
        issues.add('sub-pointer');
      }
    }
  }
  for (const event of q.all('SELECT * FROM delegation_changes ORDER BY id')) {
    if (!['sub-staged', 'sub-activated', 'sub-withdrawn', 'sub-expired', 'delegation-expired',
      'delegation-revoked', 'delegation-shrunk', 'delegation-candidate-rejected'].includes(event.operation)) {
      issues.add('unknown-delegation-event');
    }
  }
}

export function inspectIntegrity(q, identity) {
  return q.read(() => {
    const issues = new Set();
    const revisions = verifiedRows(q, identity, issues);
    const events = q.all('SELECT * FROM changes ORDER BY id');
    const projected = { highWater: 0, active: null, staged: null, lastChange: 0, seen: new Set() };
    for (const event of events) {
      applyEvent(event, revisions.get(event.serial), projected, issues);
    }
    if (revisions.size !== projected.seen.size) {
      issues.add('missing-stage-event');
    }
    stateIssues(projected, q.station(), issues);
    inspectDelegations(q, revisions, issues);
    const subCount = q.get('SELECT count(*) AS n FROM sub_revisions').n;
    const grantCount = q.get('SELECT count(*) AS n FROM grants').n;
    return {
      station: identity.name, acceptedRevisions: revisions.size, eventCount: events.length,
      grantSnapshots: grantCount, subRevisions: subCount,
      consistent: issues.size === 0, issues: [...issues],
    };
  });
}
