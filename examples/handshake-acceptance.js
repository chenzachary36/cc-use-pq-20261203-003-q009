import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  hsBrokenTopology, hsOperators, hsPolicy, hsTopology, mixedBatch, oldOnlyTrapBatch
} from './handshake-scenario.js';

// 与 examples/acceptance.js 同一风格：全部数据为本地合成文件，命令只读写本地记录库。
const folder = mkdtempSync(join(tmpdir(), 'handshake-review-example-'));
function command(...args) {
  const run = spawnSync(process.execPath, ['bin/handshake.js', ...args], {
    encoding: 'utf-8',
    env: { ...process.env, NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ''} --no-warnings`.trim() }
  });
  return {
    status: run.status,
    stdout: run.stdout.trim() ? JSON.parse(run.stdout) : null,
    stderr: run.stderr
  };
}
function errorCode(stderr) {
  const line = (stderr ?? '').split('\n').find(item => item.trimStart().startsWith('{'));
  return line ? JSON.parse(line).error : null;
}
function local(name, value) {
  const file = join(folder, name);
  writeFileSync(file, JSON.stringify(value), { mode: 0o600 });
  return file;
}

const DUTY_LABEL = {
  admitted: '✅ 准入（路由可达且握手事实符合政策与同意条件）',
  denied: '⛔ 拒绝',
  unknown: '❓ 未知（缺少可判定的握手凭据，连接成功不算合规）',
  outside_scope: '· 范围外'
};
const STAGE_LABEL = {
  pass: '已可以通过',
  route_problem: '路由有问题',
  handshake_mismatch: '握手事实不符合',
  undecidable: '尚缺可判定的事实'
};

try {
  const initFile = local('init.json', { topology: hsTopology(), policy: hsPolicy(), operators: hsOperators });
  const policyFile = local('policy.json', hsPolicy());
  const mixedFile = local('mixed.json', mixedBatch());
  const trapFile = local('trap.json', oldOnlyTrapBatch());
  const brokenFile = local('broken-topology.json', hsBrokenTopology());

  const db = join(folder, 'handshake.sqlite');
  const initialized = command('init', db, initFile);
  assert.equal(initialized.status, 0, initialized.stderr);
  assert.match(initialized.stdout.policy, /^[0-9a-f]{64}$/);

  // 只有安全员能登记政策；观察员尝试会被角色检查拒绝。
  const wrongRole = command('policy', db, 'probe-observer', policyFile);
  assert.equal(wrongRole.status, 1);
  assert.equal(errorCode(wrongRole.stderr), 'unauthorized_role');
  const policyAgain = command('policy', db, 'safety-lead', policyFile);
  assert.equal(policyAgain.status, 0, policyAgain.stderr);
  assert.equal(policyAgain.stdout.replayed, true);

  const imported = command('import', db, 'probe-observer', mixedFile);
  assert.equal(imported.status, 0, imported.stderr);
  assert.equal(imported.stdout.count, 9);
  const badActor = command('import', db, 'safety-lead', mixedFile);
  assert.equal(badActor.status, 1);
  assert.equal(errorCode(badActor.stderr), 'unauthorized_role');

  // 值班员审查整批连接：路由都满足，但握手事实不同，结论必须不同，且整批存在不符合阶段。
  const full = command('review', db);
  assert.equal(full.status, 2, full.stderr);
  const report = full.stdout;
  assert.deepEqual({
    admitted: report.counts.admitted, denied: report.counts.denied, unknown: report.counts.unknown
  }, { admitted: 5, denied: 3, unknown: 1 });
  const byRecord = new Map(report.decisions.map(item => [item.record, item]));
  assert.equal(byRecord.get('hs-co-no-handshake').admission, 'unknown');
  assert.equal(byRecord.get('hs-co-no-handshake').reasons[0].code, 'handshake_facts_missing');
  assert.equal(byRecord.get('hs-co-old-weak').reasons.map(r => r.code).join(','),
    'protocol_out_of_scope,cipher_out_of_scope');
  assert.equal(byRecord.get('hs-co-cred-wrong').reasons[0].code, 'credential_mismatch');
  assert.equal(byRecord.get('hs-co-unagreed').reasons[0].code, 'dispatch_group_not_agreed');
  assert.equal(byRecord.get('hs-co-new-standby').admission, 'admitted');

  const verdictByName = new Map(report.stages.map(stage => [stage.stage, stage.verdict]));
  assert.equal(verdictByName.get('stage-legacy'), 'pass');
  assert.equal(verdictByName.get('stage-coexist'), 'handshake_mismatch');
  assert.equal(verdictByName.get('stage-new'), 'pass');

  // 新阶段仅凭未变更备用线路的有效新身份证据即可通过，不要求所有线路一起确认。
  const newStage = command('review', db, 'stage-new');
  assert.equal(newStage.status, 0, newStage.stderr);
  assert.equal(newStage.stdout.stage.verdict, 'pass');
  assert.ok(newStage.stdout.stage.satisfiedBy.includes('hs-new-standby-ok'));

  // 路由有问题时优先归类为路由问题，而不是握手问题。
  const brokenReview = command('review', db, 'stage-coexist', brokenFile);
  assert.equal(brokenReview.status, 2);
  assert.equal(brokenReview.stdout.stage.verdict, 'route_problem');
  assert.equal(brokenReview.stdout.stage.decisions[0].reasons[0].code, 'route_device_unavailable');

  // 账簿哈希链完整。
  const verified = command('verify', db);
  assert.equal(verified.status, 0, verified.stderr);
  assert.equal(verified.stdout.passed, true);
  assert.deepEqual(verified.stdout.issues, []);
  assert.equal(verified.stdout.counts.records, 9);
  const history = command('history', db, '0', '10');
  assert.equal(history.status, 0, history.stderr);
  assert.deepEqual(history.stdout.entries.map(entry => entry.entry.kind),
    ['initialized', 'records_imported']);

  // 反例库：只有旧身份观察（含一条被误标到新阶段的旧身份记录）。
  const trapDb = join(folder, 'trap.sqlite');
  assert.equal(command('init', trapDb, initFile).status, 0);
  assert.equal(command('import', trapDb, 'probe-observer', trapFile).status, 0);
  const trapNew = command('review', trapDb, 'stage-new');
  assert.equal(trapNew.status, 2);
  assert.equal(trapNew.stdout.stage.verdict, 'handshake_mismatch');
  assert.equal(trapNew.stdout.stage.blockers[0].reasons[0].code, 'identity_not_active_in_stage');
  const trapCoexist = command('review', trapDb, 'stage-coexist');
  assert.equal(trapCoexist.status, 2);
  assert.equal(trapCoexist.stdout.stage.verdict, 'undecidable');
  assert.ok(trapCoexist.stdout.stage.missing.some(item =>
    item.code === 'target_identity_not_evidenced'));
  assert.equal(command('verify', trapDb).stdout.passed, true);

  // 值班员视图：把每条连接的实际准入结论打印出来。
  console.log('\n== 值班员收到的逐连接准入结论（均满足路由，握手事实不同）==');
  for (const decision of report.decisions) {
    const codes = decision.reasons.map(r => r.code).join(';') ||
      `matched ${decision.matched?.identity}/${decision.matched?.version}`;
    console.log(`${decision.record.padEnd(22)} ${decision.stage.padEnd(14)} ${DUTY_LABEL[decision.admission]}  [${codes}]`);
  }
  console.log('\n== 安全员的阶段判定 ==');
  for (const stage of report.stages) {
    console.log(`${stage.stage.padEnd(14)} ${STAGE_LABEL[stage.verdict]}（${stage.verdict}）`
      + (stage.blockers.length ? ` 阻断证据: ${stage.blockers.map(b => `${b.record}:${b.reasons[0].code}`).join(', ')}` : '')
      + (stage.satisfiedBy.length ? ` 有效证据: ${stage.satisfiedBy.join(', ')}` : ''));
  }
  console.log('\n== 反例：旧身份观察不能确认新身份阶段 ==');
  console.log(`trap stage-new => ${STAGE_LABEL[trapNew.stdout.stage.verdict]}；`
    + `trap stage-coexist(目标 new) => ${STAGE_LABEL[trapCoexist.stdout.stage.verdict]}`);
  console.log(`\n握手审查验收通过：记录 ${verified.stdout.counts.records} 条，`
    + `账簿事件 ${verified.stdout.through} 个，问题 ${verified.stdout.issues.length} 个。`);
} finally {
  rmSync(folder, { recursive: true, force: true });
}
