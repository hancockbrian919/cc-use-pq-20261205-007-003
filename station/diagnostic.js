import { hostname, id, integer, timestamp } from '../policy/shape.js';
import { buildRegistry, decideDelegated, explainScope } from '../policy/registry.js';
import { loadSubStates } from './delegation.js';
import { verifiedActive } from './lifecycle.js';

const responses = new Map([
  ['policy-unavailable', 'No effective policy for this query'],
  ['clock-regression', 'Station clock precedes a durable policy change'],
  ['profile-disabled', 'The active policy does not authorize this listener profile'],
  ['out-of-zone', 'Name is outside the authorized suffixes'],
  ['unsupported-class', 'The service only supports IN class'],
  ['name-unavailable', 'No live record is published under this name'],
  ['type-unavailable', 'The name is live but this record type is not supported'],
  ['answer', 'The requested address set is eligible under the active policy'],
  ['grant-not-yet-valid', 'The delegation grant for this suffix is not yet in its window'],
  ['grant-expired', 'The delegation grant for this suffix has ended and authority returned to the root'],
  ['delegation-unpublished', 'The group holds a grant but has never published a directory'],
  ['delegation-inactive', 'The group directory has been withdrawn or is outside its current authority'],
  ['sub-not-yet-valid', 'A delegated directory is prepared but its window has not started'],
  ['sub-expired', 'The delegated directory has passed its window'],
]);

export function explain(q, identity, options, at) {
  const profile = id(options.profile, 'profile');
  const name = hostname(options.name, 'name');
  const type = integer(options.type, 1, 65535, 'type');
  timestamp(at, 'explanation time');
  return q.read(() => {
    const state = q.station();
    const active = verifiedActive(q, identity, state.active);
    const window = active && { from: active.document.notBefore, through: active.document.notAfter };
    let outcome;
    let selection;
    let provenance = null;
    if (active) {
      const subStates = loadSubStates(q, identity,
        { serial: active.document.serial, document: active.document });
      const registryView = buildRegistry({ root: active, subStates });
      outcome = at < state.last_change
        ? { reason: 'clock-regression', rcode: 2, addresses: [], authoritative: false, ttl: 0 }
        : decideDelegated(registryView, profile, { name, type, klass: 1 }, at);
      selection = explainScope(registryView, profile, name);
      provenance = outcome.provenance;
    } else {
      outcome = at < state.last_change
        ? { reason: 'clock-regression', rcode: 2, addresses: [], authoritative: false, ttl: 0 }
        : { reason: 'policy-unavailable', rcode: 2, addresses: [], authoritative: false, ttl: 0 };
      selection = { matchedZones: [], grants: [], reserved: false, rootRecord: false, record: null };
    }
    return {
      station: identity.name, profile, name, type, evaluatedAt: at,
      activeSerial: state.active, stagedSerial: state.staged, window,
      selection, provenance,
      publication: {
        notPublished: ['name-unavailable', 'grant-not-yet-valid', 'sub-not-yet-valid'].includes(outcome.reason),
        noAuthority: ['out-of-zone', 'grant-expired', 'delegation-unpublished', 'sub-expired'].includes(outcome.reason),
      },
      reason: outcome.reason, detail: responses.get(outcome.reason) ?? 'No matching rule',
      response: { code: outcome.rcode, addresses: outcome.addresses, ttl: outcome.ttl },
    };
  });
}
