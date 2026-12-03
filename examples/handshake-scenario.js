import { normalizeTopology } from '../policy/topology.js';
import { digest } from '../policy/values.js';

// 全部标识、地址、凭据与观察均为本地合成数据，不对应任何真实医院或设备。
export const OLD_CREDENTIAL = digest({ synthetic: 'hospital-handover-old-cert', serial: 'SYNTH-OLD-0009' });
export const NEW_CREDENTIAL = digest({ synthetic: 'hospital-handover-new-cert', serial: 'SYNTH-NEW-0010' });
export const WRONG_CREDENTIAL = digest({ synthetic: 'a-different-presented-cert', serial: 'SYNTH-OTHER' });

export const hsZones = [
  { id: 'operator', network: '10.40.3.0/24', edge: 'core' },
  { id: 'clinic', network: '10.40.4.0/24', edge: 'clinical-edge' }
];

export const hsEndpoints = [
  { id: 'dispatch', zone: 'operator', address: '10.40.3.5' },
  { id: 'dispatch-standby', zone: 'operator', address: '10.40.3.6' },
  { id: 'dispatch-lab', zone: 'operator', address: '10.40.3.7' },
  { id: 'handover', zone: 'clinic', address: '10.40.4.8' }
];

// 路由与访问规则对三条调度线路到接收端 443 都放行；这正是“网络组已确认可达”的基线。
export function hsTopology() {
  return normalizeTopology({
    zones: structuredClone(hsZones),
    endpoints: structuredClone(hsEndpoints),
    devices: [
      {
        id: 'core', active: true, peers: ['clinical-edge'],
        routes: [
          { network: '10.40.4.0/24', via: 'clinical-edge', metric: 10 },
          { network: '10.40.0.0/16', via: 'clinical-edge', metric: 20 }
        ],
        rules: [
          { id: 'hs-core-to-clinic', action: 'allow', source: { zone: 'operator' },
            destination: { zone: 'clinic' }, protocol: 'tcp', ports: [443, 443], track: true }
        ]
      },
      {
        id: 'clinical-edge', active: true, peers: ['core'],
        routes: [{ network: '10.40.0.0/16', via: 'core', metric: 10 }],
        rules: [
          { id: 'hs-edge-to-clinic', action: 'allow', source: { zone: 'operator' },
            destination: { zone: 'clinic' }, protocol: 'tcp', ports: [443, 443], track: true }
        ]
      }
    ]
  });
}

export function hsBrokenTopology() {
  const net = hsTopology();
  net.devices.find(device => device.id === 'core').active = false;
  return normalizeTopology(net);
}

export const hsOperators = [
  { id: 'safety-lead', role: 'safety' },
  { id: 'probe-observer', role: 'observer' },
  { id: 'duty-watch', role: 'duty' }
];

// 安全员为登记的受保护服务设定的承诺：允许协议范围、新旧接收身份、三个配置阶段、
// 以及两个明确同意的调度端组和各自的有效条件。
export function hsPolicy() {
  return {
    id: 'clinic-handover-tls',
    reason: '医院接收端在同一 443 服务端口更换加密接入身份，分别核对链路可达与握手承诺',
    service: {
      source: { zone: 'operator' }, destination: { endpoint: 'handover' },
      protocol: 'tcp', port: 443
    },
    protocolScope: {
      protocol: 'tls', minVersion: 'tls1.2', maxVersion: 'tls1.3',
      ciphers: [
        'TLS_AES_256_GCM_SHA384',
        'TLS_CHACHA20_POLY1305_SHA256',
        'ECDHE-RSA-AES256-GCM-SHA384'
      ]
    },
    identities: [
      { id: 'handover-old', name: 'handover-legacy.clinic.synthetic', credential: OLD_CREDENTIAL,
        generation: 'legacy', note: '旧接收身份' },
      { id: 'handover-new', name: 'handover-new.clinic.synthetic', credential: NEW_CREDENTIAL,
        generation: 'new', note: '新接收身份' }
    ],
    stages: [
      { id: 'stage-legacy', reason: '旧身份独占同一服务端口', mode: 'legacy-only',
        activeIdentities: ['handover-old'], target: 'handover-old' },
      { id: 'stage-coexist', reason: '新旧身份同端口共存，仅明确同意的调度组按有效条件继续',
        mode: 'coexist', activeIdentities: ['handover-old', 'handover-new'], target: 'handover-new' },
      { id: 'stage-new', reason: '停用旧身份，以新身份的实际有效证据为准',
        mode: 'new-only', activeIdentities: ['handover-new'], target: 'handover-new' }
    ],
    groups: [
      {
        id: 'dispatch-primary', name: '主调度线路组', members: ['dispatch'],
        consents: [
          { identity: 'handover-old', from: '2026-11-01T00:00:00.000Z', until: '2026-12-31T23:59:59.999Z' },
          { identity: 'handover-new', from: '2026-12-01T00:00:00.000Z', until: '2027-02-28T23:59:59.999Z' }
        ]
      },
      {
        id: 'dispatch-standby', name: '未变更备用调度线路组', members: ['dispatch-standby'],
        consents: [
          { identity: 'handover-new', from: '2026-12-01T00:00:00.000Z', until: '2027-02-28T23:59:59.999Z' }
        ]
      }
    ]
  };
}

function handshake(version, cipher, identity, credential, serverName) {
  return { completed: true, version, cipher, peerIdentity: identity, credential, serverName };
}

function record(id, stage, line, observedAt, extra) {
  return {
    id, stage, line, observedAt, protocol: 'tcp', port: 443, reach: 'delivered', ...extra
  };
}

// 一批满足路由、但握手事实各不相同的连接：值班员应得到不同的准入结论。
export function mixedBatch() {
  return {
    batch: 'probe-mixed-20261203',
    source: { id: 'synthetic-probe-hospital', kind: 'synthetic-handshake', trusted: true,
      label: '本地合成握手探针（仅合成标识）' },
    from: '2026-12-03T00:00:00.000Z',
    until: '2026-12-03T03:00:00.000Z',
    records: [
      record('hs-legacy-ok', 'stage-legacy', 'dispatch', '2026-12-03T00:10:00.000Z', {
        handshake: handshake('tls1.2', 'ECDHE-RSA-AES256-GCM-SHA384',
          'handover-old', OLD_CREDENTIAL, 'handover-legacy.clinic.synthetic')
      }),
      record('hs-co-new-standby', 'stage-coexist', 'dispatch-standby', '2026-12-03T01:05:00.000Z', {
        handshake: handshake('tls1.3', 'TLS_AES_256_GCM_SHA384',
          'handover-new', NEW_CREDENTIAL, 'handover-new.clinic.synthetic')
      }),
      record('hs-co-new-primary', 'stage-coexist', 'dispatch', '2026-12-03T01:10:00.000Z', {
        handshake: handshake('tls1.3', 'TLS_CHACHA20_POLY1305_SHA256',
          'handover-new', NEW_CREDENTIAL, 'handover-new.clinic.synthetic')
      }),
      record('hs-co-old-weak', 'stage-coexist', 'dispatch', '2026-12-03T01:15:00.000Z', {
        handshake: handshake('tls1.0', 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
          'handover-old', OLD_CREDENTIAL, 'handover-legacy.clinic.synthetic')
      }),
      record('hs-co-cred-wrong', 'stage-coexist', 'dispatch-standby', '2026-12-03T01:20:00.000Z', {
        handshake: handshake('tls1.3', 'TLS_AES_256_GCM_SHA384',
          'handover-new', WRONG_CREDENTIAL, 'handover-new.clinic.synthetic')
      }),
      // 合规组只能看到“已送达”：没有任何握手凭据，必须保持未知而不是准入。
      record('hs-co-no-handshake', 'stage-coexist', 'dispatch', '2026-12-03T01:25:00.000Z', {
        handshake: null, note: '探针只记录到 TCP 已送达'
      }),
      // 该线路不在任何明确同意的调度端组内，即使新身份握手事实正确也不能继续。
      record('hs-co-unagreed', 'stage-coexist', 'dispatch-lab', '2026-12-03T01:30:00.000Z', {
        handshake: handshake('tls1.3', 'TLS_AES_256_GCM_SHA384',
          'handover-new', NEW_CREDENTIAL, 'handover-new.clinic.synthetic')
      }),
      // 未变更的备用调度线路提供了足够的新身份有效证据，无需所有线路一起确认。
      record('hs-new-standby-ok', 'stage-new', 'dispatch-standby', '2026-12-03T02:05:00.000Z', {
        handshake: handshake('tls1.3', 'TLS_AES_256_GCM_SHA384',
          'handover-new', NEW_CREDENTIAL, 'handover-new.clinic.synthetic')
      }),
      record('hs-new-primary-ok', 'stage-new', 'dispatch', '2026-12-03T02:10:00.000Z', {
        handshake: handshake('tls1.3', 'TLS_CHACHA20_POLY1305_SHA256',
          'handover-new', NEW_CREDENTIAL, 'handover-new.clinic.synthetic')
      })
    ]
  };
}

// 反例批次：新身份阶段只拿到旧身份观察（或把旧身份记录标到新阶段），不能据此确认。
export function oldOnlyTrapBatch() {
  return {
    batch: 'probe-trap-old-only',
    source: { id: 'synthetic-probe-hospital', kind: 'synthetic-handshake', trusted: true,
      label: '本地合成握手探针（仅合成标识）' },
    from: '2026-12-03T04:00:00.000Z',
    until: '2026-12-03T06:00:00.000Z',
    records: [
      record('hs-trap-old-coexist', 'stage-coexist', 'dispatch', '2026-12-03T04:10:00.000Z', {
        handshake: handshake('tls1.2', 'ECDHE-RSA-AES256-GCM-SHA384',
          'handover-old', OLD_CREDENTIAL, 'handover-legacy.clinic.synthetic')
      }),
      record('hs-trap-old-mislabeled', 'stage-new', 'dispatch', '2026-12-03T05:10:00.000Z', {
        handshake: handshake('tls1.2', 'ECDHE-RSA-AES256-GCM-SHA384',
          'handover-old', OLD_CREDENTIAL, 'handover-legacy.clinic.synthetic')
      })
    ]
  };
}
