import {
  array, date, description, id, indexed, must, number, object, options
} from '../policy/values.js';

const SOURCE_KINDS = ['synthetic-handshake', 'synthetic-probe'];
const REACH_SIGNALS = ['delivered', 'blocked', 'no-response'];
const FAILURE_CODES = /^[a-z][a-z0-9-]{0,47}$/;

function source(raw) {
  object(raw, ['id', 'kind', 'trusted'], ['label']);
  must(typeof raw.trusted === 'boolean', 'invalid_trust', '来源可信标记必须是布尔值');
  const result = {
    id: id(raw.id),
    kind: options(raw.kind, SOURCE_KINDS),
    trusted: raw.trusted
  };
  if (raw.label !== undefined) result.label = description(raw.label);
  return result;
}

function handshake(raw) {
  object(raw, ['completed'], ['version', 'cipher', 'peerIdentity', 'credential', 'serverName', 'failure']);
  must(typeof raw.completed === 'boolean', 'invalid_handshake', '握手完成标记必须是布尔值');
  const result = { completed: raw.completed };
  if (raw.version !== undefined) result.version = options(raw.version, [
    'tls1.0', 'tls1.1', 'tls1.2', 'tls1.3'
  ]);
  if (raw.cipher !== undefined) {
    must(typeof raw.cipher === 'string' && raw.cipher.length <= 96, 'invalid_cipher_fact', '协商套件记录无效');
    result.cipher = raw.cipher;
  }
  if (raw.peerIdentity !== undefined) result.peerIdentity = id(raw.peerIdentity);
  if (raw.credential !== undefined) {
    must(typeof raw.credential === 'string' && /^[0-9a-f]{64}$/.test(raw.credential),
      'invalid_credential_fact', '握手凭据应为 SHA-256 指纹');
    result.credential = raw.credential;
  }
  if (raw.serverName !== undefined) {
    must(typeof raw.serverName === 'string' && raw.serverName.trim().length > 0 && raw.serverName.length <= 253,
      'invalid_server_name', '接收端服务名记录无效');
    result.serverName = raw.serverName.trim();
  }
  if (raw.failure !== undefined) {
    must(typeof raw.failure === 'string' && FAILURE_CODES.test(raw.failure),
      'invalid_handshake_failure', '握手失败原因应为简短编号');
    result.failure = raw.failure;
  }
  if (!raw.completed) {
    must(result.failure !== undefined, 'handshake_failure_required', '登记未完成握手时需要失败原因');
  }
  return result;
}

export function handshakeRecord(raw, windowFrom, windowUntil) {
  object(raw, ['id', 'stage', 'line', 'observedAt'],
    ['to', 'protocol', 'port', 'reach', 'handshake', 'note']);
  const observedAt = date(raw.observedAt);
  must(observedAt >= windowFrom && observedAt <= windowUntil,
    'record_outside_window', '握手观察记录不在批次采集时段内');
  const result = {
    id: id(raw.id),
    stage: id(raw.stage),
    line: id(raw.line),
    observedAt: raw.observedAt
  };
  if (raw.to !== undefined) result.to = id(raw.to);
  result.protocol = raw.protocol === undefined ? 'tcp' : options(raw.protocol, ['tcp', 'udp']);
  result.port = raw.port === undefined ? null : number(raw.port, 1, 65535);
  if (raw.reach !== undefined) result.reach = options(raw.reach, REACH_SIGNALS);
  if (raw.handshake !== undefined && raw.handshake !== null) {
    result.handshake = handshake(raw.handshake);
  } else {
    result.handshake = null;
  }
  if (raw.note !== undefined) result.note = description(raw.note);
  return result;
}

// 本地只读导入的合成握手记录批次。导入只解析与留档，不访问网络、不修改来源文件。
export function normalizeHandshakeBatch(raw) {
  object(raw, ['batch', 'source', 'from', 'until', 'records']);
  const batch = id(raw.batch);
  const origin = source(raw.source);
  const from = date(raw.from);
  const until = date(raw.until);
  must(until >= from && until - from <= 72 * 3600 * 1000, 'bad_batch_window', '采集窗口最多 72 小时');
  const records = array(raw.records, 500, item => handshakeRecord(item, from, until), 1);
  indexed(records);
  return { batch, source: origin, from: raw.from, until: raw.until, records };
}

export function assertTrustedSource(batch) {
  must(batch.source.trusted === true, 'untrusted_source', '只能导入来源可信的合成握手观察');
  return batch.source;
}
