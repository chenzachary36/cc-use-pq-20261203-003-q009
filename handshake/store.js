import { DatabaseSync } from 'node:sqlite';
import { must } from '../policy/values.js';

const schema = `
CREATE TABLE hs_workspace (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  identity TEXT NOT NULL,
  state TEXT NOT NULL
) STRICT;
CREATE TABLE hs_topology (
  fingerprint TEXT PRIMARY KEY,
  document TEXT NOT NULL
) STRICT;
CREATE TABLE hs_policies (
  digest TEXT PRIMARY KEY,
  document TEXT NOT NULL,
  actor TEXT NOT NULL,
  at TEXT NOT NULL
) STRICT;
CREATE TABLE hs_batches (
  id TEXT PRIMARY KEY,
  digest TEXT NOT NULL,
  document TEXT NOT NULL,
  actor TEXT NOT NULL,
  at TEXT NOT NULL
) STRICT;
CREATE TABLE hs_records (
  id TEXT PRIMARY KEY,
  batch TEXT NOT NULL,
  digest TEXT NOT NULL,
  document TEXT NOT NULL
) STRICT;
CREATE TABLE hs_events (
  sequence INTEGER PRIMARY KEY,
  previous TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  body TEXT NOT NULL
) STRICT;
`;

export function openDatabase(file) {
  const sql = new DatabaseSync(file);
  try {
    sql.exec('PRAGMA busy_timeout=4000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;');
    const version = sql.prepare('PRAGMA user_version').get().user_version;
    must(version === 0 || version === 2, 'unsupported_database', '不支持的握手记录库版本');
    if (version === 0) {
      sql.exec(schema);
      sql.exec('PRAGMA user_version=2');
    }
    sql.exec('COMMIT');
  } catch (error) {
    sql.close();
    throw error;
  }

  const statements = new Map();
  function compiled(query) {
    if (!statements.has(query)) statements.set(query, sql.prepare(query));
    return statements.get(query);
  }

  function transact(mode, run) {
    sql.exec(mode);
    try {
      const value = run();
      sql.exec('COMMIT');
      return value;
    } catch (error) {
      sql.exec('ROLLBACK');
      throw error;
    }
  }

  return {
    first(query, ...parameters) {
      return compiled(query).get(...parameters);
    },
    all(query, ...parameters) {
      return compiled(query).all(...parameters);
    },
    execute(query, ...parameters) {
      return compiled(query).run(...parameters);
    },
    write(run) {
      return transact('BEGIN IMMEDIATE', run);
    },
    read(run) {
      return transact('BEGIN', run);
    },
    close() {
      sql.close();
    }
  };
}

export function workspace(db) {
  const row = db.first('SELECT identity,state FROM hs_workspace WHERE singleton=1');
  must(row, 'handshake_uninitialized', '请先初始化握手审查记录库');
  return { identity: row.identity, ...JSON.parse(row.state) };
}

export function patchWorkspace(db, instance, updates) {
  const state = { ...instance, ...updates };
  delete state.identity;
  db.execute('UPDATE hs_workspace SET state=? WHERE singleton=1', JSON.stringify(state));
}
