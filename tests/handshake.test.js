import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { openHandshake } from '../handshake/session.js';
import { normalizeHandshakeBatch } from '../handshake/records.js';
import { normalizeHandshakePolicy } from '../handshake/policy.js';
import { reviewHandshake } from '../handshake/evaluate.js';
import {
  hsOperators, hsPolicy, hsTopology, mixedBatch, oldOnlyTrapBatch, hsBrokenTopology,
  NEW_CREDENTIAL
} from '../examples/handshake-scenario.js';

const clock = '2026-12-03T03:00:00.000Z';
const error = code => exception => exception.code === code;

function fixture() {
  const net = hsTopology();
  const policy = normalizeHandshakePolicy(hsPolicy(), net);
  const batch = normalizeHandshakeBatch(mixedBatch());
  return { net, policy, records: batch.records, batch };
}

function batchWith(records, extra = {}) {
  return normalizeHandshakeBatch({
    batch: 'unit-batch',
    source: { id: 'unit-probe', kind: 'synthetic-handshake', trusted: true },
    from: '2026-12-03T00:00:00.000Z',
    until: '2026-12-03T06:00:00.000Z',
    records,
    ...extra
  });
}

function conn(id, stage, line, observedAt, handshake, extra = {}) {
  return { id, stage, line, observedAt, protocol: 'tcp', port: 443, reach: 'delivered', handshake, ...extra };
}

function goodNewHandshake(overrides = {}) {
  return {
    completed: true, version: 'tls1.3', cipher: 'TLS_AES_256_GCM_SHA384',
    peerIdentity: 'handover-new', credential: NEW_CREDENTIAL,
    serverName: 'handover-new.clinic.synthetic', ...overrides
  };
}

test('政策合同校验协议范围、身份、阶段与同意条件', () => {
  const net = hsTopology();
  assert.ok(normalizeHandshakePolicy(hsPolicy(), net).id === 'clinic-handover-tls');
  const reversed = structuredClone(hsPolicy());
  reversed.protocolScope.minVersion = 'tls1.3';
  reversed.protocolScope.maxVersion = 'tls1.2';
  assert.throws(() => normalizeHandshakePolicy(reversed, net), error('protocol_range_reversed'));

  const badMember = structuredClone(hsPolicy());
  badMember.groups[0].members = ['dispatch', 'ghost-line'];
  assert.throws(() => normalizeHandshakePolicy(badMember, net), error('unknown_endpoint'));

  const coexistNoOld = structuredClone(hsPolicy());
  coexistNoOld.stages[1].activeIdentities = ['handover-new'];
  assert.throws(() => normalizeHandshakePolicy(coexistNoOld, net), error('coexist_needs_both'));

  const doubleMembership = structuredClone(hsPolicy());
  doubleMembership.groups[1].members = ['dispatch-standby', 'dispatch'];
  assert.throws(() => normalizeHandshakePolicy(doubleMembership, net),
    error('duplicate_group_membership'));

  const badWindow = structuredClone(hsPolicy());
  badWindow.groups[1].consents[0].until = '2026-11-01T00:00:00.000Z';
  assert.throws(() => normalizeHandshakePolicy(badWindow, net), error('consent_window_reversed'));

  const badCredential = structuredClone(hsPolicy());
  badCredential.identities[0].credential = 'not-a-hash';
  assert.throws(() => normalizeHandshakePolicy(badCredential, net), error('invalid_hash'));

  const untrusted = { ...mixedBatch(), source: { ...mixedBatch().source, trusted: false } };
  assert.throws(() => openHandshakeFixtureImport(untrusted), error('untrusted_source'));
});

// 轻量会话辅助：仅验证导入可信来源检查，不建库。
function openHandshakeFixtureImport(raw) {
  const dir = mkdtempSync(join(tmpdir(), 'hs-policy-'));
  const api = openHandshake(join(dir, 'x.sqlite'), () => clock);
  try {
    api.initialize({ topology: hsTopology(), policy: hsPolicy(), operators: hsOperators });
    return api.importBatch('probe-observer', raw);
  } finally {
    api.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test('缺少握手凭据时保持未知，传输已送达永远不算合规', () => {
  const { net, policy } = fixture();
  const onlyDelivered = batchWith([
    conn('r-delivered', 'stage-new', 'dispatch-standby', '2026-12-03T01:00:00.000Z', null)
  ]).records;
  const report = reviewHandshake(net, policy, onlyDelivered);
  const decision = report.decisions[0];
  assert.equal(decision.admission, 'unknown');
  assert.equal(decision.bucket, 'undecidable');
  assert.equal(decision.reasons[0].code, 'handshake_facts_missing');
  assert.equal(report.stages[2].verdict, 'undecidable');

  const missingCredential = batchWith([
    conn('r-partial', 'stage-new', 'dispatch-standby', '2026-12-03T01:05:00.000Z',
      goodNewHandshake({ credential: undefined }))
  ]).records;
  const partial = reviewHandshake(net, policy, missingCredential);
  assert.equal(partial.decisions[0].admission, 'unknown');
  assert.equal(partial.decisions[0].reasons[0].code, 'handshake_credential_incomplete');
  assert.match(partial.decisions[0].reasons[0].detail, /credential/);

  const failedHandshake = batchWith([
    conn('r-failed', 'stage-new', 'dispatch-standby', '2026-12-03T01:10:00.000Z',
      { completed: false, failure: 'certificate-rejected' })
  ]).records;
  const failed = reviewHandshake(net, policy, failedHandshake);
  assert.equal(failed.decisions[0].admission, 'denied');
  assert.equal(failed.decisions[0].bucket, 'handshake_mismatch');
  assert.equal(failed.decisions[0].reasons[0].code, 'handshake_not_completed');
});

test('路由全部满足但握手事实不同的连接得到不一样的准入结论', () => {
  const { net, policy, records } = fixture();
  const report = reviewHandshake(net, policy, records);
  const byId = new Map(report.decisions.map(item => [item.record, item]));
  assert.deepEqual(report.counts, {
    records: 9, admitted: 5, denied: 3, unknown: 1, outsideScope: 0,
    stages: { pass: 2, route_problem: 0, handshake_mismatch: 1, undecidable: 0 }
  });
  for (const decision of report.decisions) {
    assert.equal(decision.route.forward.result, 'delivered', `${decision.record} 路由应可达`);
  }
  assert.equal(byId.get('hs-legacy-ok').admission, 'admitted');
  assert.equal(byId.get('hs-co-new-standby').matched.version, 'tls1.3');
  assert.deepEqual(byId.get('hs-co-old-weak').reasons.map(r => r.code),
    ['protocol_out_of_scope', 'cipher_out_of_scope']);
  assert.equal(byId.get('hs-co-cred-wrong').reasons[0].code, 'credential_mismatch');
  assert.equal(byId.get('hs-co-no-handshake').admission, 'unknown');
  assert.equal(byId.get('hs-co-unagreed').reasons[0].code, 'dispatch_group_not_agreed');
  assert.deepEqual(report.stages.map(s => [s.stage, s.verdict]), [
    ['stage-legacy', 'pass'],
    ['stage-coexist', 'handshake_mismatch'],
    ['stage-new', 'pass']
  ]);
  const coexist = report.stages[1];
  assert.deepEqual(coexist.blockers.map(b => b.record),
    ['hs-co-old-weak', 'hs-co-cred-wrong', 'hs-co-unagreed']);
});

test('旧身份证据不能确认新身份阶段，未变线路的充分新证据可单独通过', () => {
  const { net, policy } = fixture();
  const trap = normalizeHandshakeBatch(oldOnlyTrapBatch());
  const trapReport = reviewHandshake(net, policy, trap.records);
  const trapNew = trapReport.stages.find(s => s.stage === 'stage-new');
  assert.equal(trapNew.verdict, 'handshake_mismatch');
  assert.equal(trapNew.blockers[0].reasons[0].code, 'identity_not_active_in_stage');
  const trapCoexist = trapReport.stages.find(s => s.stage === 'stage-coexist');
  assert.equal(trapCoexist.verdict, 'undecidable');
  assert.ok(trapCoexist.missing.some(m => m.code === 'target_identity_not_evidenced'));

  // 新身份阶段完全没有记录时，旧阶段的观察不会被跨阶段拿来充数。
  const oldOnly = batchWith([
    conn('old-good', 'stage-coexist', 'dispatch', '2026-12-03T04:10:00.000Z', {
      completed: true, version: 'tls1.2', cipher: 'ECDHE-RSA-AES256-GCM-SHA384',
      peerIdentity: 'handover-old', credential: fixture().policy.identities[0].credential,
      serverName: 'handover-legacy.clinic.synthetic'
    })
  ]).records;
  const forNew = reviewHandshake(net, policy, oldOnly, { stageId: 'stage-new' });
  assert.equal(forNew.stage.verdict, 'undecidable');
  assert.ok(forNew.stage.missing.some(m => m.code === 'stage_no_observations'));
  assert.throws(() => reviewHandshake(net, policy, oldOnly, { stageId: 'missing-stage' }),
    error('unknown_stage'));

  // 只有未变更的备用线路一条有效新证据，新阶段即可通过，不要求主线路同时确认。
  const standbyOnly = batchWith([
    conn('new-standby', 'stage-new', 'dispatch-standby', '2026-12-03T02:05:00.000Z',
      goodNewHandshake())
  ]).records;
  const standbyReview = reviewHandshake(net, policy, standbyOnly, { stageId: 'stage-new' });
  assert.equal(standbyReview.stage.verdict, 'pass');
  assert.deepEqual(standbyReview.stage.satisfiedBy, ['new-standby']);
  assert.equal(standbyReview.stage.identityRollup.find(i => i.identity === 'handover-new').admitted, 1);
});

test('路由故障优先判为路由问题，并定位到离线设备', () => {
  const { policy, records } = fixture();
  const broken = reviewHandshake(hsBrokenTopology(), policy, records);
  assert.deepEqual(broken.stages.map(s => s.verdict),
    ['route_problem', 'route_problem', 'route_problem']);
  const decision = broken.decisions.find(d => d.record === 'hs-co-new-standby');
  assert.equal(decision.bucket, 'route_problem');
  assert.equal(decision.reasons[0].code, 'route_device_unavailable');
  assert.equal(decision.reasons[0].at, 'core');
  // 设备在规则匹配前已离线，路径引擎不产生规则跳；阻断位置由 at 给出。
  assert.deepEqual(decision.route.forward.trace, []);
  assert.equal(broken.stages[0].routes[0].outcome, 'forward_failed');
});

test('调度组同意必须明确且在采集时刻有效', () => {
  const { net, policy } = fixture();
  const expired = batchWith([
    conn('r-expired', 'stage-new', 'dispatch-standby', '2027-03-01T00:00:00.000Z',
      goodNewHandshake())
  ], { from: '2027-03-01T00:00:00.000Z', until: '2027-03-02T00:00:00.000Z' }).records;
  const expiredReview = reviewHandshake(net, policy, expired);
  assert.equal(expiredReview.decisions[0].reasons[0].code, 'consent_window_expired');

  const noNewConsent = structuredClone(policy);
  noNewConsent.groups[0].consents = noNewConsent.groups[0].consents
    .filter(item => item.identity === 'handover-old');
  const primaryNew = batchWith([
    conn('r-no-consent', 'stage-coexist', 'dispatch', '2026-12-03T01:10:00.000Z',
      goodNewHandshake({ cipher: 'TLS_CHACHA20_POLY1305_SHA256' }))
  ]).records;
  const review = reviewHandshake(net, noNewConsent, primaryNew);
  assert.equal(review.decisions[0].reasons[0].code, 'consent_not_effective');
});

test('记录库会话：角色、导入去重、重启续账、篡改可核验', t => {
  const dir = mkdtempSync(join(tmpdir(), 'hs-session-'));
  const file = join(dir, 'handshake.sqlite');
  let api = openHandshake(file, () => clock);
  t.after(() => {
    api.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const init = api.initialize({ topology: hsTopology(), policy: hsPolicy(), operators: hsOperators });
  assert.equal(init.replayed, false);
  assert.equal(api.initialize({ topology: hsTopology(), policy: hsPolicy(), operators: hsOperators })
    .replayed, true);
  assert.throws(() => api.setPolicy('probe-observer', hsPolicy()), error('unauthorized_role'));
  const policySet = api.setPolicy('safety-lead', hsPolicy());
  assert.equal(policySet.replayed, true);
  assert.throws(() => api.importBatch('safety-lead', mixedBatch()), error('unauthorized_role'));
  const imported = api.importBatch('probe-observer', mixedBatch());
  assert.equal(imported.count, 9);
  assert.equal(api.importBatch('probe-observer', mixedBatch()).replayed, true);

  const dup = batchWith([
    conn('hs-legacy-ok', 'stage-legacy', 'dispatch', '2026-12-03T00:10:00.000Z',
      fixture().records[0].handshake)
  ], { batch: 'dup-batch' });
  assert.throws(() => api.importBatch('probe-observer', dup), error('duplicate_handshake_record'));

  const untrusted = { ...mixedBatch(), batch: 'untrusted-batch',
    source: { ...mixedBatch().source, trusted: false } };
  assert.throws(() => api.importBatch('probe-observer', untrusted), error('untrusted_source'));

  const review = api.review();
  assert.equal(review.counts.records, 9);
  assert.equal(api.review({ stage: 'stage-new' }).stage.verdict, 'pass');
  assert.throws(() => api.review({ stage: 'nope' }), error('unknown_stage'));
  assert.deepEqual(api.verifyRecords().issues, []);
  assert.equal(api.verifyRecords().through, 2);
  const page = api.history({ limit: 1 });
  assert.equal(page.entries[0].entry.kind, 'initialized');
  assert.equal(page.next.after, 1);

  api.close();
  api = openHandshake(file, () => clock);
  assert.equal(api.status().recordCount, 9);
  assert.equal(api.verifyRecords().passed, true);

  const store = new DatabaseSync(file);
  try {
    store.prepare("UPDATE hs_events SET body=json_set(body,'$.actor','intruder') WHERE sequence=2").run();
    const verified = api.verifyRecords();
    assert.equal(verified.passed, false);
    assert.ok(verified.issues.some(issue => issue.code === 'hs_event_integrity'));
  } finally {
    store.close();
  }
});

test('CLI 走完整命令面并给出不同退出码', t => {
  const dir = mkdtempSync(join(tmpdir(), 'hs-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  function file(name, value) {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(value), { mode: 0o600 });
    return path;
  }
  function cli(...args) {
    return spawnSync(process.execPath, ['bin/handshake.js', ...args], {
      encoding: 'utf-8',
      env: { ...process.env, NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ''} --no-warnings`.trim() }
    });
  }
  const db = join(dir, 'handshake.sqlite');
  const initFile = file('init.json', { topology: hsTopology(), policy: hsPolicy(), operators: hsOperators });
  const mixedFile = file('mixed.json', mixedBatch());
  const brokenFile = file('broken.json', hsBrokenTopology());

  const init = cli('init', db, initFile);
  assert.equal(init.status, 0, init.stderr);
  const importRun = cli('import', db, 'probe-observer', mixedFile);
  assert.equal(importRun.status, 0, importRun.stderr);

  const full = cli('review', db);
  assert.equal(full.status, 2);
  const fullJson = JSON.parse(full.stdout);
  assert.equal(fullJson.counts.denied, 3);
  assert.equal(fullJson.decisions.some(d => d.admission === 'unknown'), true);

  const newStage = cli('review', db, 'stage-new');
  assert.equal(newStage.status, 0, newStage.stderr);
  assert.equal(JSON.parse(newStage.stdout).stage.verdict, 'pass');

  const broken = cli('review', db, 'stage-coexist', brokenFile);
  assert.equal(broken.status, 2);
  assert.equal(JSON.parse(broken.stdout).stage.verdict, 'route_problem');

  // 只给一个文件参数时按拓扑快照解释，整批阶段都应判为路由问题。
  const brokenOnly = cli('review', db, brokenFile);
  assert.equal(brokenOnly.status, 2);
  const brokenOnlyJson = JSON.parse(brokenOnly.stdout);
  assert.ok(brokenOnlyJson.stages.every(stage => stage.verdict === 'route_problem'));
  assert.equal(brokenOnlyJson.topologySource, 'supplied');

  const unknownStage = cli('review', db, 'ghost-stage');
  assert.equal(unknownStage.status, 1);
  assert.equal(JSON.parse(unknownStage.stderr.split('\n').find(l => l.startsWith('{'))).error,
    'unknown_stage');

  const verified = cli('verify', db);
  assert.equal(verified.status, 0, verified.stderr);
  assert.equal(JSON.parse(verified.stdout).passed, true);

  const help = cli();
  assert.equal(help.status, 0);
  assert.ok(JSON.parse(help.stdout).commands.includes('review 记录库 [阶段编号] [拓扑文件]'));
});
