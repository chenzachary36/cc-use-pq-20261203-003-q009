import { normalizeTopology } from '../policy/topology.js';
import { array, digest, id, indexed, must, object, options, ordered } from '../policy/values.js';
import { normalizeHandshakePolicy, policyDigest } from './policy.js';
import { assertTrustedSource, normalizeHandshakeBatch } from './records.js';
import { reviewHandshake } from './evaluate.js';
import { appendEvent, readLedger, verifyHandshakeLedger } from './ledger.js';
import { openDatabase, patchWorkspace, workspace } from './store.js';

const ROLES = ['safety', 'observer', 'duty'];

function member(raw) {
  object(raw, ['id', 'role']);
  return { id: id(raw.id), role: options(raw.role, ROLES) };
}

function role(instance, actor, expected) {
  const handle = id(actor);
  const found = instance.operators.find(item => item.id === handle);
  must(found?.role === expected, 'unauthorized_role', `操作者 ${handle} 未登记 ${expected} 职责`);
  return handle;
}

function loadJsonRow(db, query, parameter, missingCode, missingMessage) {
  const row = db.first(query, parameter);
  must(row, missingCode, missingMessage);
  return JSON.parse(row.document);
}

export function openHandshake(file, clock = () => new Date().toISOString()) {
  const db = openDatabase(file);
  function time() {
    const at = clock();
    // 复用统一时间格式校验，保证账簿时间戳都是三位毫秒 UTC。
    must(/^20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(at), 'invalid_time', '时钟输出格式无效');
    return at;
  }
  function event(kind, detail) {
    return appendEvent(db, { kind, at: time(), ...detail });
  }

  return {
    initialize(raw) {
      object(raw, ['topology', 'policy', 'operators']);
      const topologyDoc = normalizeTopology(raw.topology);
      const policy = normalizeHandshakePolicy(raw.policy, topologyDoc);
      const operators = ordered(array(raw.operators, 100, member, 2));
      indexed(operators);
      must(['safety', 'observer'].every(roleName => operators.some(op => op.role === roleName)),
        'missing_operator_role', '握手审查需要安全审核员和可信观察登记员');
      const topologyFingerprint = digest(topologyDoc);
      const currentPolicyDigest = policyDigest(policy);
      const identity = digest({ topology: topologyFingerprint, policy: currentPolicyDigest, operators });
      return db.write(() => {
        const row = db.first('SELECT identity FROM hs_workspace WHERE singleton=1');
        if (row) {
          must(row.identity === identity, 'already_initialized', '该握手记录库已绑定其他基线');
          const state = workspace(db);
          return { identity: state.identity, topology: state.topology, policy: state.policy, replayed: true };
        }
        const state = { topology: topologyFingerprint, policy: currentPolicyDigest, operators };
        db.execute('INSERT INTO hs_workspace VALUES (1,?,?)', identity, JSON.stringify(state));
        db.execute('INSERT INTO hs_topology (fingerprint,document) VALUES (?,?)',
          topologyFingerprint, JSON.stringify(topologyDoc));
        db.execute('INSERT INTO hs_policies (digest,document,actor,at) VALUES (?,?,?,?)',
          currentPolicyDigest, JSON.stringify(policy), 'initializer', time());
        event('initialized', { identity, topology: topologyFingerprint, policy: currentPolicyDigest });
        return { identity, topology: topologyFingerprint, policy: currentPolicyDigest, replayed: false };
      });
    },

    setPolicy(operator, rawPolicy) {
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const topologyDoc = loadJsonRow(db,
          'SELECT document FROM hs_topology WHERE fingerprint=?', instance.topology,
          'missing_topology', '登记拓扑快照缺失');
        const policy = normalizeHandshakePolicy(rawPolicy, topologyDoc);
        const hash = policyDigest(policy);
        if (instance.policy === hash) {
          return { replayed: true, digest: hash, policy };
        }
        const existing = db.first('SELECT digest FROM hs_policies WHERE digest=?', hash);
        if (!existing) {
          db.execute('INSERT INTO hs_policies (digest,document,actor,at) VALUES (?,?,?,?)',
            hash, JSON.stringify(policy), actor, time());
        }
        patchWorkspace(db, instance, { policy: hash });
        event('policy_set', { policy: hash, id: policy.id, actor });
        return { replayed: false, digest: hash, policy };
      });
    },

    importBatch(operator, rawBatch) {
      const batch = normalizeHandshakeBatch(rawBatch);
      assertTrustedSource(batch);
      const batchHash = digest(batch);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'observer');
        const found = db.first('SELECT id,digest,actor FROM hs_batches WHERE id=?', batch.batch);
        if (found) {
          must(found.digest === batchHash && found.actor === actor,
            'duplicate_batch', '该记录批次编号已用于其他内容或登记员');
          return { batch: batch.batch, digest: batchHash, count: batch.records.length, replayed: true };
        }
        for (const record of batch.records) {
          must(!db.first('SELECT id FROM hs_records WHERE id=?', record.id),
            'duplicate_handshake_record', `握手记录编号重复 ${record.id}`);
        }
        db.execute('INSERT INTO hs_batches (id,digest,document,actor,at) VALUES (?,?,?,?,?)',
          batch.batch, batchHash, JSON.stringify(batch), actor, time());
        for (const record of batch.records) {
          db.execute('INSERT INTO hs_records (id,batch,digest,document) VALUES (?,?,?,?)',
            record.id, batch.batch, digest(record), JSON.stringify(record));
        }
        event('records_imported', {
          batch: batch.batch, digest: batchHash, actor,
          source: batch.source.id, trusted: true, records: batch.records.map(item => item.id)
        });
        return { batch: batch.batch, digest: batchHash, count: batch.records.length,
          records: batch.records.map(item => item.id), replayed: false };
      });
    },

    review(options = {}) {
      return db.read(() => {
        const instance = workspace(db);
        const storedTopology = loadJsonRow(db,
          'SELECT document FROM hs_topology WHERE fingerprint=?', instance.topology,
          'missing_topology', '登记拓扑快照缺失');
        const policy = loadJsonRow(db,
          'SELECT document FROM hs_policies WHERE digest=?', instance.policy,
          'missing_policy', '登记的握手安全政策缺失');
        let topologyDoc = storedTopology;
        if (options.topology !== undefined) {
          topologyDoc = normalizeTopology(options.topology);
        }
        const rows = db.all('SELECT document FROM hs_records ORDER BY rowid');
        const records = rows.map(row => JSON.parse(row.document));
        const report = reviewHandshake(topologyDoc, policy, records,
          options.stage === undefined ? {} : { stageId: options.stage });
        return {
          ...report,
          policyDigest: instance.policy,
          storedTopology: instance.topology,
          topologySource: options.topology === undefined ? 'registered' : 'supplied'
        };
      });
    },

    status() {
      return db.read(() => {
        const instance = workspace(db);
        const policy = loadJsonRow(db,
          'SELECT document FROM hs_policies WHERE digest=?', instance.policy,
          'missing_policy', '登记的握手安全政策缺失');
        const batches = db.all('SELECT id,actor,at,document FROM hs_batches ORDER BY rowid')
          .map(row => ({ id: row.id, actor: row.actor, at: row.at,
            records: JSON.parse(row.document).records.length }));
        const tail = db.first('SELECT max(sequence) AS tail FROM hs_events').tail ?? 0;
        return {
          identity: instance.identity,
          topology: instance.topology,
          policy: {
            digest: instance.policy,
            id: policy.id,
            reason: policy.reason,
            service: policy.service,
            protocolScope: policy.protocolScope,
            identities: policy.identities.map(item => ({ id: item.id, generation: item.generation, name: item.name })),
            stages: policy.stages.map(item => ({ id: item.id, mode: item.mode, target: item.target,
              activeIdentities: item.activeIdentities })),
            groups: policy.groups.map(item => ({ id: item.id, members: item.members,
              consents: item.consents.length }))
          },
          operators: instance.operators,
          batches,
          recordCount: db.first('SELECT count(*) AS count FROM hs_records').count,
          events: tail
        };
      });
    },

    verifyRecords() {
      return db.read(() => verifyHandshakeLedger(db));
    },

    history(cursor) {
      return db.read(() => readLedger(db, cursor));
    },

    close() {
      db.close();
    }
  };
}
