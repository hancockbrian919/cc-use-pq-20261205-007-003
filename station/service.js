import { keyFingerprint } from '../policy/document.js';
import { decide } from '../policy/lookup.js';
import { buildRegistry, decideDelegated, explainScope } from '../policy/registry.js';
import { preview } from '../policy/preview.js';
import { explain } from './diagnostic.js';
import {
  activateSub, describeSubRevision, expireSubs, loadSubStates, stageSub, subStatus, withdrawSub,
} from './delegation.js';
import { inspectIntegrity } from './integrity.js';
import { check, id, timestamp, integer } from '../policy/shape.js';
import { activate, compareRevisions, describeRevision, expire, information, stage, verifiedActive, withdraw } from './lifecycle.js';
import { createMetrics, metricsReport } from './metrics.js';
import { changePage, delegationChangePage, openRepository } from './repository.js';

export function createStation({ database, name, key, clock = Date.now }) {
  const identity = { name: id(name, 'station'), key };
  const q = openRepository(database, identity.name, keyFingerprint(key));
  const counters = createMetrics(q);
  const now = () => timestamp(clock(), 'clock');
  let registry = null;
  let cachedSerial;
  let cachedSubGen = -1;
  let lastReading = 0;

  function rebuild(state) {
    const advertised = state.active;
    if (advertised === null) {
      registry = null;
      cachedSerial = null;
      cachedSubGen = state.sub_generation;
      return;
    }
    const active = verifiedActive(q, identity, advertised);
    const subStates = loadSubStates(q, identity, { serial: advertised, document: active.document });
    registry = buildRegistry({ root: active, subStates });
    cachedSerial = advertised;
    cachedSubGen = state.sub_generation;
  }

  try {
    rebuild(q.station());
  } catch (error) {
    q.close();
    throw error;
  }

  function rootView() {
    return verifiedActive(q, identity, q.station().active);
  }

  function resolve(profile, question, transport) {
    const reading = now();
    let state = q.station();
    if (cachedSerial && state.active === cachedSerial && reading >= registry.until) {
      expire(q, identity, cachedSerial, reading);
      state = q.station();
    }
    if (state.active !== cachedSerial || state.sub_generation !== cachedSubGen) {
      rebuild(state);
    }
    if (registry) {
      const due = [...registry.delegated.values()].some((entry) =>
        reading >= entry.grant.notAfter || (entry.sub && reading >= entry.sub.notAfter));
      if (due) {
        expireSubs(q, identity, { serial: cachedSerial, document: rootView().document }, reading);
        state = q.station();
        rebuild(state);
      }
    }
    let result;
    if (reading < Math.max(lastReading, state.last_change)) {
      result = { reason: 'clock-regression', rcode: 2, authoritative: false, addresses: [], ttl: 0 };
    } else {
      lastReading = reading;
      result = registry
        ? decideDelegated(registry, profile, question, reading)
        : decide(null, profile, question, reading);
    }
    counters.record({ profile, serial: cachedSerial ?? 0, transport, reason: result.reason, now: reading });
    return result;
  }

  return {
    resolve,
    stage: (raw) => stage(q, identity, raw, now()),
    activate: (value) => activate(q, identity, value, now()),
    withdraw: (value) => withdraw(q, value, now()),
    stageSub: (envelope) => stageSub(q, identity, envelope, now()),
    activateSub: (value) => activateSub(q, identity, value, now()),
    withdrawSub: (value) => withdrawSub(q, identity, value, now()),
    delegations: () => subStatus(q, identity, now()),
    subRevision: (grantSerial, serial) =>
      describeSubRevision(q, identity, grantSerial, serial, now()),
    delegationChanges: (after, limit) =>
      delegationChangePage(q, integer(after, 0, Number.MAX_SAFE_INTEGER, 'after'),
        integer(limit, 1, 100, 'limit')),
    preview: (at) => preview(compareRevisions(q, identity, timestamp(at, 'preview time'))),
    revision: (serial) => describeRevision(q, identity, integer(serial, 1, Number.MAX_SAFE_INTEGER, 'serial'), now()),
    explain: (options) => explain(q, identity, options, now()),
    audit: () => inspectIntegrity(q, identity),
    status: () => information(q, identity, now()),
    changes: (after, limit) => changePage(q, integer(after, 0, Number.MAX_SAFE_INTEGER, 'after'),
      integer(limit, 1, 100, 'limit')),
    counters(from, through, profile = null) {
      timestamp(from, 'from');
      timestamp(through, 'through');
      check(through > from && through - from <= 72 * 3600_000, 'invalid_window', 'Use a range of at most 72 hours');
      return metricsReport(q, from, through, profile === null ? null : id(profile, 'profile'));
    },
    flush: () => counters.flush(now()),
    close() {
      try {
        counters.flush(now());
      } finally {
        q.close();
      }
    },
  };
}
