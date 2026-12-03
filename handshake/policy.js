import { select } from '../policy/contracts.js';
import { topology } from '../policy/topology.js';
import {
  array, checkHash, date, description, digest, id, indexed, must, number, object, options, ordered
} from '../policy/values.js';

// 合成握手事实使用的协议版本词汇表。数值顺序即“范围”的高低顺序。
export const VERSION_RANK = {
  'tls1.0': 10,
  'tls1.1': 11,
  'tls1.2': 12,
  'tls1.3': 13
};

const STAGE_MODES = ['legacy-only', 'coexist', 'new-only'];
const IDENTITY_GENERATIONS = ['legacy', 'new'];

function selector(raw) {
  object(raw, [], ['zone', 'endpoint']);
  must(Object.keys(raw).length === 1, 'bad_selector', '服务范围须指定一个分区或一个终端');
  return raw.zone !== undefined ? { zone: id(raw.zone) } : { endpoint: id(raw.endpoint) };
}

function serviceScope(raw, net) {
  object(raw, ['source', 'destination', 'protocol', 'port']);
  const result = {
    source: selector(raw.source),
    destination: selector(raw.destination),
    protocol: options(raw.protocol, ['tcp', 'udp']),
    port: number(raw.port, 1, 65535)
  };
  must(select(net, result.source).length > 0, 'service_source_empty', '受保护服务的调度侧没有登记终端');
  must(select(net, result.destination).length > 0, 'service_destination_empty', '受保护服务的接收侧没有登记终端');
  return result;
}

function scope(raw) {
  object(raw, ['protocol', 'minVersion', 'maxVersion'], ['ciphers']);
  must(raw.protocol === 'tls', 'invalid_protocol_scope', '加密接入协议范围仅登记合成 TLS 族');
  const min = options(raw.minVersion, Object.keys(VERSION_RANK));
  const max = options(raw.maxVersion, Object.keys(VERSION_RANK));
  must(VERSION_RANK[min] <= VERSION_RANK[max], 'protocol_range_reversed', '允许协议范围的下限高于上限');
  const ciphers = raw.ciphers === undefined ? [] : array(raw.ciphers, 32, cipher => {
    must(typeof cipher === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{2,79}$/.test(cipher),
      'invalid_cipher', '协商套件编号无效');
    return cipher;
  }, 1);
  must(new Set(ciphers).size === ciphers.length, 'duplicate_cipher', '协议套件范围重复');
  return { protocol: 'tls', minVersion: min, maxVersion: max, ciphers };
}

function identity(raw) {
  object(raw, ['id', 'name', 'credential', 'generation'], ['note']);
  const result = {
    id: id(raw.id),
    name: description(raw.name),
    credential: checkHash(raw.credential),
    generation: options(raw.generation, IDENTITY_GENERATIONS)
  };
  if (raw.note !== undefined) result.note = description(raw.note);
  return result;
}

function stage(raw, identityIds) {
  object(raw, ['id', 'reason', 'mode', 'activeIdentities', 'target']);
  const active = array(raw.activeIdentities, 10, value => id(value), 1);
  must(new Set(active).size === active.length, 'duplicate_entry', `阶段 ${raw.id} 的活跃身份重复`);
  must(active.every(name => identityIds.has(name)), 'unknown_identity', '阶段引用了未登记的接收身份');
  const target = id(raw.target);
  must(active.includes(target), 'stage_target_inactive', '阶段确认目标必须是该阶段仍在服务的身份');
  return {
    id: id(raw.id),
    reason: description(raw.reason),
    mode: options(raw.mode, STAGE_MODES),
    activeIdentities: [...active].sort(),
    target
  };
}

function consent(raw, identityIds) {
  object(raw, ['identity', 'from', 'until']);
  const identity = id(raw.identity);
  must(identityIds.has(identity), 'unknown_identity', '同意条件引用了未登记的接收身份');
  const from = date(raw.from);
  const until = date(raw.until);
  must(until >= from, 'consent_window_reversed', '调度组同意有效期的结束早于开始');
  return { identity, from: raw.from, until: raw.until };
}

function group(raw, endpointIds, identityIds) {
  object(raw, ['id', 'name', 'members', 'consents']);
  const members = array(raw.members, 50, value => id(value), 1);
  must(new Set(members).size === members.length, 'duplicate_entry', `调度组 ${raw.id} 的线路重复`);
  must(members.every(name => endpointIds.has(name)), 'unknown_endpoint', '调度组包含未登记的调度线路');
  const consents = array(raw.consents, 100, value => consent(value, identityIds), 1);
  return { id: id(raw.id), name: description(raw.name), members: [...members].sort(), consents };
}

// 安全员登记的受保护服务承诺：协议范围、接收端身份、配置阶段与调度端组的明确同意条件。
// net 可以是已解析拓扑（Map 索引）或规范化拓扑；这里统一重新解析。
export function normalizeHandshakePolicy(raw, rawNet) {
  object(raw, ['id', 'reason', 'service', 'protocolScope', 'identities', 'stages', 'groups']);
  const net = topology(rawNet);
  const service = serviceScope(raw.service, net);
  const protocolScope = scope(raw.protocolScope);
  const identities = ordered(array(raw.identities, 10, identity, 1));
  const identityIds = indexed(identities);
  must(identities.some(item => item.generation === 'legacy') && identities.some(item => item.generation === 'new'),
    'identity_generation_missing', '新旧接收身份都需要登记（合成迁移场景）');
  // 阶段是迁移时间线上的有序观察点，保留申报顺序（与变更方案 stages 一致）。
  const stages = array(raw.stages, 24, value => stage(value, identityIds), 1);
  indexed(stages);
  must(stages.every(item => item.mode !== 'coexist'
    || (item.activeIdentities.some(name => identityIds.get(name).generation === 'legacy')
      && item.activeIdentities.some(name => identityIds.get(name).generation === 'new'))),
    'coexist_needs_both', '共存阶段必须同时包含新旧两代接收身份');
  const endpointIds = new Set([...net.endpoints.values()].map(item => item.id));
  const groups = ordered(array(raw.groups, 50, value => group(value, endpointIds, identityIds), 1));
  indexed(groups);
  const membership = new Map();
  for (const entry of groups) {
    for (const line of entry.members) {
      must(!membership.has(line), 'duplicate_group_membership', `调度线路 ${line} 同时属于多个同意组`);
      membership.set(line, entry.id);
    }
  }
  return {
    id: id(raw.id),
    reason: description(raw.reason),
    service,
    protocolScope,
    identities,
    stages,
    groups
  };
}

export function policyDigest(policy) {
  return digest(policy);
}

export function indexPolicy(policy) {
  return {
    identities: new Map(policy.identities.map(item => [item.id, item])),
    stages: new Map(policy.stages.map(item => [item.id, item])),
    groupsByLine: new Map(policy.groups.flatMap(group => group.members.map(line => [line, group])))
  };
}

export function versionRank(version) {
  return VERSION_RANK[version] ?? null;
}
