import { checkHash, digest, must, number, object } from '../policy/values.js';

export const HS_SEED = '0'.repeat(64);

export function appendEvent(db, entry) {
  const last = db.first('SELECT sequence,hash FROM hs_events ORDER BY sequence DESC LIMIT 1');
  const previous = last?.hash ?? HS_SEED;
  const sequence = (last?.sequence ?? 0) + 1;
  const hash = digest({ previous, sequence, entry });
  db.execute('INSERT INTO hs_events VALUES(?,?,?,?)', sequence, previous, hash, JSON.stringify(entry));
  return { sequence, previous, hash, entry };
}

export function readLedger(db, cursor = {}) {
  object(cursor, [], ['after', 'limit', 'anchor']);
  const after = cursor.after === undefined ? 0 : number(cursor.after, 0, Number.MAX_SAFE_INTEGER - 101);
  const limit = cursor.limit === undefined ? 25 : number(cursor.limit, 1, 100);
  const anchor = cursor.anchor === undefined ? null : checkHash(cursor.anchor);
  const previous = after === 0 ? HS_SEED
    : db.first('SELECT hash FROM hs_events WHERE sequence=?', after)?.hash;
  must(previous, 'event_cursor_missing', '回查位置不存在');
  must(!anchor || anchor === previous, 'event_anchor_mismatch', '记录与提供的外部锚点不符');
  const rows = db.all('SELECT sequence,previous,hash,body FROM hs_events WHERE sequence>? ORDER BY sequence LIMIT ?',
    after, limit + 1);
  const page = rows.slice(0, limit);
  let last = previous;
  let seq = after;
  const issues = [];
  const entries = page.map(row => {
    const entry = JSON.parse(row.body);
    seq += 1;
    if (row.sequence !== seq || row.previous !== last
        || row.hash !== digest({ previous: row.previous, sequence: row.sequence, entry })) {
      issues.push({ sequence: row.sequence, code: 'hs_event_integrity' });
    }
    last = row.hash;
    seq = row.sequence;
    return { sequence: row.sequence, previous: row.previous, hash: row.hash, entry };
  });
  return { entries, issues, checkpoint: { after: seq, anchor: last },
    next: rows.length > limit ? { after: seq, anchor: last } : null };
}

export function verifyHandshakeLedger(db) {
  const tail = db.first('SELECT max(sequence) AS tail FROM hs_events').tail ?? 0;
  const issues = [];
  const notes = [];
  let offset = { after: 0 };
  do {
    const page = readLedger(db, { ...offset, limit: 100 });
    issues.push(...page.issues);
    notes.push(...page.entries);
    offset = page.next;
  } while (offset);

  const state = workspaceSafe(db);
  const knownKinds = new Set(['initialized', 'policy_set', 'records_imported']);
  for (const row of notes) {
    const event = row.entry;
    if (!knownKinds.has(event.kind)) {
      issues.push({ sequence: row.sequence, code: 'hs_unknown_event' });
      continue;
    }
    if (event.kind === 'initialized') {
      const topology = db.first('SELECT fingerprint FROM hs_topology WHERE fingerprint=?', event.topology);
      const policy = db.first('SELECT digest FROM hs_policies WHERE digest=?', event.policy);
      if (event.identity !== state?.identity || !topology || !policy) {
        issues.push({ sequence: row.sequence, code: 'hs_initialized_integrity' });
      }
    }
    if (event.kind === 'policy_set') {
      const policy = db.first('SELECT digest FROM hs_policies WHERE digest=?', event.policy);
      if (!policy) issues.push({ sequence: row.sequence, code: 'hs_policy_missing' });
    }
    if (event.kind === 'records_imported') {
      const batch = db.first('SELECT id,digest FROM hs_batches WHERE id=?', event.batch);
      if (!batch || batch.digest !== event.digest) {
        issues.push({ sequence: row.sequence, code: 'hs_batch_integrity' });
      }
      for (const id of event.records ?? []) {
        const record = db.first('SELECT id,batch FROM hs_records WHERE id=?', id);
        if (!record || record.batch !== event.batch) {
          issues.push({ sequence: row.sequence, code: 'hs_record_integrity', record: id });
        }
      }
    }
  }

  if (state) {
    const topology = db.first('SELECT fingerprint FROM hs_topology WHERE fingerprint=?', state.topology);
    const policy = db.first('SELECT digest FROM hs_policies WHERE digest=?', state.policy);
    if (!topology || !policy) issues.push({ sequence: tail, code: 'hs_workspace_integrity' });
  }
  const recordCount = db.first('SELECT count(*) AS count FROM hs_records').count;
  const batchCount = db.first('SELECT count(*) AS count FROM hs_batches').count;
  const policyCount = db.first('SELECT count(*) AS count FROM hs_policies').count;
  return { passed: issues.length === 0, through: tail, issues,
    counts: { policies: policyCount, batches: batchCount, records: recordCount } };
}

function workspaceSafe(db) {
  const row = db.first('SELECT identity,state FROM hs_workspace WHERE singleton=1');
  return row ? { identity: row.identity, ...JSON.parse(row.state) } : null;
}
