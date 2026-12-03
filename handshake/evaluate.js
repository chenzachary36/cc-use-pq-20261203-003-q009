import { select } from '../policy/contracts.js';
import { topology } from '../policy/topology.js';
import { digest, must, Problem } from '../policy/values.js';
import { evaluateFlow } from '../verification/path.js';
import { VERSION_RANK, indexPolicy, versionRank } from './policy.js';

// 值班员可见的准入结论与安全员的四类阶段结论共用同一套判定。
export const ADMISSION_LABELS = {
  admitted: '准入',
  denied: '拒绝',
  unknown: '事实不足-未知',
  outside_scope: '不在受保护服务范围'
};

export const STAGE_VERDICT_LABELS = {
  pass: '已可以通过',
  route_problem: '路由有问题',
  handshake_mismatch: '握手事实不符合',
  undecidable: '尚缺可判定的事实'
};

function reason(code, detail, extra = {}) {
  return { code, detail, ...extra };
}

function routeView(route) {
  return {
    outcome: route.outcome,
    forward: {
      result: route.forward.result,
      at: route.forward.at ?? null,
      trace: (route.forward.trace ?? []).map(hop => ({
        device: hop.device, action: hop.action, rule: hop.rule ?? null, mechanism: hop.mechanism
      }))
    },
    reverse: route.reverse ? { result: route.reverse.result, at: route.reverse.at ?? null } : null
  };
}

function unknownDecision(record, checks, reasons, route = null) {
  return {
    record: record.id, stage: record.stage, line: record.line,
    observedAt: record.observedAt, identity: record.handshake?.peerIdentity ?? null,
    transportSignal: record.reach ?? null,
    admission: 'unknown', bucket: 'undecidable', label: ADMISSION_LABELS.unknown,
    reasons, checks, ...(route ? { route } : {})
  };
}

function deniedDecision(record, bucket, checks, reasons, route = null) {
  return {
    record: record.id, stage: record.stage, line: record.line,
    observedAt: record.observedAt, identity: record.handshake?.peerIdentity ?? null,
    transportSignal: record.reach ?? null,
    admission: 'denied', bucket,
    label: bucket === 'route_problem' ? '拒绝-路由不可达' : '拒绝-握手承诺不符',
    reasons, checks, ...(route ? { route } : {})
  };
}

function admittedDecision(record, checks, matched, route) {
  return {
    record: record.id, stage: record.stage, line: record.line,
    observedAt: record.observedAt, identity: matched.identity,
    transportSignal: record.reach ?? null,
    admission: 'admitted', bucket: 'pass', label: ADMISSION_LABELS.admitted,
    reasons: [], checks, matched, route
  };
}

// 对一条合成握手观察做独立判定。路由事实来自登记拓扑的确定性路径分析，
// 记录里的 delivered 只是合规组的粗粒度“已送达”标记，不能替代握手凭据。
export function decideRecord({ net, policy, index, record }) {
  const checks = {};
  const service = policy.service;

  if (record.protocol !== service.protocol
      || (record.port !== null && record.port !== service.port)) {
    return {
      record: record.id, stage: record.stage, line: record.line,
      observedAt: record.observedAt, identity: record.handshake?.peerIdentity ?? null,
      transportSignal: record.reach ?? null,
      admission: 'outside_scope', bucket: null, label: ADMISSION_LABELS.outside_scope,
      reasons: [reason('flow_out_of_scope',
        `记录 ${record.protocol}/${record.port ?? '?'} 不属于受保护服务 ${service.protocol}/${service.port}`)],
      checks
    };
  }

  const sourceEndpoint = net.endpoints.get(record.line);
  if (!sourceEndpoint) {
    return unknownDecision(record, checks, [reason('line_not_registered', `调度线路 ${record.line} 未在拓扑中登记`)]);
  }
  let destinationEndpoint = null;
  if (record.to !== undefined) {
    destinationEndpoint = net.endpoints.get(record.to);
  } else if (service.destination.endpoint !== undefined) {
    destinationEndpoint = net.endpoints.get(service.destination.endpoint);
  } else {
    const targets = select(net, service.destination);
    destinationEndpoint = targets.length === 1 ? targets[0] : null;
  }
  if (!destinationEndpoint) {
    return unknownDecision(record, checks,
      [reason('destination_unresolved', '无法把观察对应到唯一的接收端终端')]);
  }

  const flow = { source: sourceEndpoint, destination: destinationEndpoint,
    protocol: service.protocol, port: service.port };
  const route = evaluateFlow(net, flow, { kind: 'required', returnPort: 49152 });
  const routeViewed = routeView(route);
  checks.route = route.outcome;

  if (!route.pass) {
    const forwardCode = route.forward.result !== 'delivered'
      ? `route_${route.forward.result}` : 'return_failed';
    const at = route.forward.at ?? route.reverse?.at ?? null;
    return deniedDecision(record, 'route_problem', checks,
      [reason(forwardCode, `链路在 ${at ?? '未知节点'} 不可达（${route.outcome}）`, { at })], routeViewed);
  }

  const stage = index.stages.get(record.stage);
  if (!stage) {
    return deniedDecision(record, 'handshake_mismatch', checks,
      [reason('stage_not_registered', `采集阶段 ${record.stage} 未在安全政策中登记`)], routeViewed);
  }
  checks.stage = stage.id;

  const handshake = record.handshake;
  if (!handshake) {
    return unknownDecision(record, checks, [
      reason('handshake_facts_missing', '只有传输层“已送达”观察，缺少协商协议、接收身份与握手凭据，保持未知')
    ], routeViewed);
  }

  if (handshake.completed === false) {
    return deniedDecision(record, 'handshake_mismatch', checks, [
      reason('handshake_not_completed', `握手未完成：${handshake.failure ?? 'unknown_failure'}`,
        { failure: handshake.failure ?? null })
    ], routeViewed);
  }

  const missing = [];
  if (!handshake.version) missing.push('version');
  if (!handshake.peerIdentity) missing.push('peerIdentity');
  if (!handshake.credential) missing.push('credential');
  if (policy.protocolScope.ciphers.length > 0 && !handshake.cipher) missing.push('cipher');
  if (missing.length > 0) {
    return unknownDecision(record, checks, [
      reason('handshake_credential_incomplete', `握手凭据不完整，缺少 ${missing.join('、')}，不能判定合规`)
    ], routeViewed);
  }

  const identity = index.identities.get(handshake.peerIdentity);
  if (!identity) {
    return deniedDecision(record, 'handshake_mismatch', checks,
      [reason('identity_not_registered', `接收身份 ${handshake.peerIdentity} 未由安全员登记`)], routeViewed);
  }
  checks.identity = identity.id;

  if (!stage.activeIdentities.includes(identity.id)) {
    return deniedDecision(record, 'handshake_mismatch', checks, [
      reason('identity_not_active_in_stage',
        `身份 ${identity.id}（${identity.generation}）在阶段 ${stage.id} 不是活跃接收身份；旧身份观察不能确认采用新身份的阶段`,
        { activeIdentities: stage.activeIdentities })
    ], routeViewed);
  }
  checks.identityActiveInStage = true;

  const scope = policy.protocolScope;
  const rank = versionRank(handshake.version);
  if (rank === null) {
    return unknownDecision(record, checks,
      [reason('protocol_version_unrecognized', `协商版本 ${handshake.version} 不在合成协议词汇表中`)], routeViewed);
  }
  const mismatchReasons = [];
  if (rank < VERSION_RANK[scope.minVersion] || rank > VERSION_RANK[scope.maxVersion]) {
    mismatchReasons.push(reason('protocol_out_of_scope',
      `协商协议 ${handshake.version} 超出允许范围 ${scope.minVersion}–${scope.maxVersion}`));
    checks.protocol = 'out_of_scope';
  } else {
    checks.protocol = 'in_scope';
  }
  if (scope.ciphers.length > 0) {
    if (!scope.ciphers.includes(handshake.cipher)) {
      mismatchReasons.push(reason('cipher_out_of_scope', `协商套件 ${handshake.cipher} 不在允许清单内`));
      checks.cipher = 'out_of_list';
    } else {
      checks.cipher = 'in_list';
    }
  } else {
    checks.cipher = 'not_constrained';
  }
  if (handshake.serverName !== undefined && handshake.serverName !== identity.name) {
    mismatchReasons.push(reason('server_name_mismatch',
      `协商服务名 ${handshake.serverName} 与登记身份名 ${identity.name} 不符`));
  }
  if (handshake.credential !== identity.credential) {
    mismatchReasons.push(reason('credential_mismatch',
      '出示的握手凭据与安全员登记的接收端身份指纹不一致'));
  }
  if (mismatchReasons.length > 0) {
    return deniedDecision(record, 'handshake_mismatch', checks, mismatchReasons, routeViewed);
  }

  const group = index.groupsByLine.get(record.line);
  if (!group) {
    return deniedDecision(record, 'handshake_mismatch', checks, [
      reason('dispatch_group_not_agreed',
        `调度线路 ${record.line} 不属于任何明确同意该接收身份的调度端组，共存阶段不得继续`)
    ], routeViewed);
  }
  const at = Date.parse(record.observedAt);
  const consent = group.consents.find(item => item.identity === identity.id
    && Date.parse(item.from) <= at && at <= Date.parse(item.until));
  if (!consent) {
    const agreedIdentity = group.consents.some(item => item.identity === identity.id);
    return deniedDecision(record, 'handshake_mismatch', checks, [
      agreedIdentity
        ? reason('consent_window_expired',
          `调度端组 ${group.id} 对身份 ${identity.id} 的同意在采集时刻 ${record.observedAt} 不在有效条件内`)
        : reason('consent_not_effective',
          `调度端组 ${group.id} 没有明确同意接收身份 ${identity.id}，不能依照该条件继续`)
    ], routeViewed);
  }
  checks.consent = { group: group.id, from: consent.from, until: consent.until };

  return admittedDecision(record, checks, {
    identity: identity.id,
    generation: identity.generation,
    name: identity.name,
    version: handshake.version,
    cipher: handshake.cipher,
    group: group.id,
    consent: { from: consent.from, until: consent.until }
  }, routeViewed);
}

function scopeRoutes(net, policy) {
  const destination = policy.service.destination.endpoint !== undefined
    ? net.endpoints.get(policy.service.destination.endpoint)
    : select(net, policy.service.destination)[0];
  return select(net, policy.service.source).map(line => {
    const result = evaluateFlow(net, {
      source: line, destination, protocol: policy.service.protocol, port: policy.service.port
    }, { kind: 'required', returnPort: 49152 });
    return {
      line: line.id,
      outcome: result.outcome,
      forward: { result: result.forward.result, at: result.forward.at ?? null },
      reverse: result.reverse ? { result: result.reverse.result, at: result.reverse.at ?? null } : null
    };
  });
}

export function evaluateStage({ net, policy, index, stage, records, decisions }) {
  const byRecord = new Map(decisions.map(item => [item.record, item]));
  const rows = records.filter(record => record.stage === stage.id)
    .map(record => byRecord.get(record.id))
    .filter(Boolean);
  const inService = rows.filter(item => item.admission !== 'outside_scope');

  const routeBlockers = inService.filter(item => item.bucket === 'route_problem');
  const mismatchRows = inService.filter(item => item.admission === 'denied'
    && item.bucket === 'handshake_mismatch');
  const unknownRows = inService.filter(item => item.admission === 'unknown');
  const admittedRows = inService.filter(item => item.admission === 'admitted');
  const targetRows = admittedRows.filter(item => item.identity === stage.target);

  const identityRollup = policy.identities.map(identity => {
    const forIdentity = inService.filter(item => item.identity === identity.id);
    return {
      identity: identity.id,
      generation: identity.generation,
      name: identity.name,
      active: stage.activeIdentities.includes(identity.id),
      target: identity.id === stage.target,
      admitted: forIdentity.filter(item => item.admission === 'admitted').length,
      mismatch: forIdentity.filter(item => item.admission === 'denied').length,
      unknown: forIdentity.filter(item => item.admission === 'unknown').length
    };
  });

  let verdict;
  let verdictReason;
  let blockers = [];
  let missing = [];
  let satisfiedBy = [];

  if (routeBlockers.length > 0) {
    verdict = 'route_problem';
    verdictReason = 'stage_route_failed';
    blockers = routeBlockers.map(item => ({
      record: item.record, line: item.line, reasons: item.reasons
    }));
  } else if (mismatchRows.length > 0) {
    verdict = 'handshake_mismatch';
    verdictReason = 'stage_handshake_facts_conflict';
    blockers = mismatchRows.map(item => ({
      record: item.record, line: item.line, identity: item.identity, reasons: item.reasons
    }));
  } else if (targetRows.length > 0) {
    verdict = 'pass';
    verdictReason = 'target_identity_evidence_sufficient';
    satisfiedBy = targetRows.map(item => item.record);
  } else {
    verdict = 'undecidable';
    verdictReason = 'stage_evidence_incomplete';
    const codes = [...new Set(unknownRows.flatMap(item => item.reasons.map(r => r.code)))];
    missing = codes.map(code => ({ code, records: unknownRows.filter(item =>
      item.reasons.some(r => r.code === code)).map(item => item.record) }));
    if (inService.length === 0) {
      missing.unshift({ code: 'stage_no_observations', records: [] });
    }
    missing.push({
      code: 'target_identity_not_evidenced',
      detail: `阶段目标身份 ${stage.target} 没有足够的有效握手证据；仅适用于其他身份（如旧身份）的观察不能确认本阶段`,
      records: admittedRows.filter(item => item.identity !== stage.target).map(item => item.record)
    });
  }

  return {
    stage: stage.id,
    reason: stage.reason,
    mode: stage.mode,
    target: stage.target,
    activeIdentities: [...stage.activeIdentities],
    verdict,
    verdictLabel: STAGE_VERDICT_LABELS[verdict],
    verdictReason,
    counts: {
      records: rows.length,
      admitted: admittedRows.length,
      denied: inService.filter(item => item.admission === 'denied').length,
      unknown: unknownRows.length,
      outsideScope: rows.length - inService.length
    },
    routes: scopeRoutes(net, policy),
    identityRollup,
    decisions: rows,
    blockers,
    missing,
    satisfiedBy
  };
}

// 安全审查主入口：拓扑与政策为已规范化文档，records 为已规范化记录数组。
export function reviewHandshake(topologyDoc, policy, records, options = {}) {
  must(policy && Array.isArray(policy.identities) && Array.isArray(policy.stages),
    'bad_policy', '缺少已登记的握手安全政策');
  const net = topology(topologyDoc);
  const index = indexPolicy(policy);
  const decisions = records.map(record => decideRecord({ net, policy, index, record }));
  const stages = policy.stages.map(stage =>
    evaluateStage({ net, policy, index, stage, records, decisions }));

  if (options.stageId !== undefined) {
    const selected = stages.find(item => item.stage === options.stageId);
    must(selected, 'unknown_stage', `没有登记阶段 ${options.stageId}`);
    return {
      topology: digest(topologyDoc),
      policyId: policy.id,
      stage: selected,
      decisions: selected.decisions
    };
  }

  const counts = {
    records: records.length,
    admitted: decisions.filter(item => item.admission === 'admitted').length,
    denied: decisions.filter(item => item.admission === 'denied').length,
    unknown: decisions.filter(item => item.admission === 'unknown').length,
    outsideScope: decisions.filter(item => item.admission === 'outside_scope').length,
    stages: {
      pass: stages.filter(item => item.verdict === 'pass').length,
      route_problem: stages.filter(item => item.verdict === 'route_problem').length,
      handshake_mismatch: stages.filter(item => item.verdict === 'handshake_mismatch').length,
      undecidable: stages.filter(item => item.verdict === 'undecidable').length
    }
  };
  return { topology: digest(topologyDoc), policyId: policy.id, counts, decisions, stages };
}

export function assertStageReview(report) {
  const stages = report.stages ?? [report.stage];
  const failing = stages.filter(item => item.verdict !== 'pass');
  if (failing.length > 0) {
    throw new Problem('stage_not_passed',
      `阶段审查未全部通过：${failing.map(item => `${item.stage}=${item.verdict}`).join(', ')}`);
  }
  return report;
}
