import { closeSync, constants, existsSync, fchmodSync, fstatSync, openSync, renameSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { sshRule } from "./ssh-auth.mjs";

export const demoPaceIntervals = Object.freeze({
  observational: [12000, 18000],
  presentation: [5000, 7000],
  fast: [2000, 3000],
});
const scoreKeys = { ports: "scorePorts", syn: "scoreSyn", spike: "scoreSpike", echo: "scoreEcho", ssh: "scoreSsh" };
const scoreDefaults = { scorePorts: 65, scoreSyn: 70, scoreSpike: 45, scoreEcho: 25, scoreSsh: 85 };
export const defaultSettings = Object.freeze({ ports: 12, syn: 30, spike: 100, retention: 30, demoPace: "presentation", sound: true, ...scoreDefaults });
export const limits = Object.freeze({ ports: 50, syn: 100, spike: 250, retention: 365, scorePorts: 100, scoreSyn: 100, scoreSpike: 100, scoreEcho: 100, scoreSsh: 100 });
export const settingMinimum = key => key.startsWith("score") ? 0 : key === "retention" ? 1 : 2;
export const rules = Object.freeze({
  ports: ["Possible port scan", "Distinct TCP destination ports", "medium"],
  syn: ["Repeated SYN activity", "TCP connection starts", "high"],
  spike: ["Traffic spike", "Packets from one source", "medium"],
  echo: ["Repeated ping requests", "ICMP echo requests from one source", "low"],
  ssh: ["Possible SSH brute-force attempt", "Failed SSH logins from one source", "high", sshRule.window],
});

export const now = () => Date.now() / 1000;

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function scoreAlert(rule, observed, threshold, config = defaultSettings, related = 0) {
  const baseline = Object.hasOwn(scoreKeys, rule) ? config[scoreKeys[rule]] : 40;
  const excess = threshold > 0 ? Math.min(10, Math.max(0, Math.round(10 * (observed / threshold - 1)))) : 0;
  return Math.min(100, baseline + excess + 15 * Math.min(2, related));
}

function shapeAlert(row) {
  const [title, metric, severity, window = 10] = Object.hasOwn(rules, row.rule)
    ? rules[row.rule]
    : ["Unrecognized alert", "Observed activity", "medium"];
  return { ...row, title, metric, severity, window, score: row.score ?? scoreAlert(row.rule, row.observed, row.threshold) };
}

function csvRow(values) {
  return values.map(value => {
    const plain = String(value ?? "");
    const text = typeof value === "string" && /^(?:[\t\r\n]|\s*[=+@-])/.test(plain) ? "'" + plain : plain;
    return /[",\r\n]/.test(text) ? '"' + text.replaceAll('"', '""') + '"' : text;
  }).join(",") + "\r\n";
}

// Read one page at a time so a slow export never holds an active SQLite cursor.
function* exportRows(db, select, sessionId) {
  const pageSize = 256;
  const order = " ORDER BY ts, rowid LIMIT ?";
  const first = db.prepare(select + order);
  const next = db.prepare(select + " AND (ts, rowid) > (?, ?)" + order);
  let rows = first.all(sessionId, pageSize);
  while (rows.length) {
    yield* rows;
    if (rows.length < pageSize) break;
    const { ts, cursor } = rows.at(-1);
    // Older databases allowed NULL timestamps. SQLite sorts them before numbers.
    rows = ts === null
      ? db.prepare(select + " AND (ts IS NOT NULL OR rowid > ?)" + order).all(sessionId, cursor, pageSize)
      : next.all(sessionId, ts, cursor, pageSize);
  }
}

function protectDatabaseFile(filename, create = false) {
  if (filename === ":memory:") return;
  const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | (create ? constants.O_CREAT : 0);
  const fd = openSync(filename, flags, 0o600);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.uid !== process.getuid() || info.nlink !== 1) {
      throw new Error("Database must be a regular file owned by the current user with no hard links.");
    }
    if ((info.mode & 0o777) !== 0o600) fchmodSync(fd, 0o600);
  } finally {
    closeSync(fd);
  }
}

function configureJournal(db) {
  db.exec("PRAGMA busy_timeout=3000");
  const { journal_mode: mode } = db.prepare("PRAGMA journal_mode=DELETE").get();
  if (mode !== "delete" && mode !== "memory") {
    throw new Error("Could not switch the database to rollback journaling.");
  }
}

export function migrateLegacyDatabase(legacyFilename, filename) {
  if (existsSync(filename) || !existsSync(legacyFilename)) return;
  protectDatabaseFile(legacyFilename);
  const legacy = new DatabaseSync(legacyFilename);
  try {
    // SQLite checkpoints the legacy WAL before switching to DELETE mode.
    configureJournal(legacy);
  } finally {
    legacy.close();
  }
  renameSync(legacyFilename, filename);
}

export class Storage {
  #protectedSessions = new Map();

  constructor(filename) {
    protectDatabaseFile(filename, true);
    this.db = new DatabaseSync(filename);
    try {
      this.initialize();
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  initialize() {
    configureJournal(this.db);
    this.db.exec(`
      PRAGMA foreign_keys=ON;
      CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, mode TEXT NOT NULL, started REAL NOT NULL, ended REAL
      );
      CREATE TABLE IF NOT EXISTS traffic (
        session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE, ts INTEGER,
        protocol TEXT, source TEXT, packets INTEGER, bytes INTEGER,
        PRIMARY KEY(session_id, ts, protocol, source)
      );
      CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE,
        ts REAL, rule TEXT, source TEXT, observed INTEGER, threshold INTEGER, score INTEGER
      );
      CREATE INDEX IF NOT EXISTS alerts_session ON alerts(session_id, id);
      CREATE INDEX IF NOT EXISTS alerts_session_time ON alerts(session_id, ts);
      CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS session_totals (
        session_id INTEGER PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
        packets INTEGER NOT NULL, bytes INTEGER NOT NULL, alerts INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS sessions_ended ON sessions(ended);
    `);
    if (!this.db.prepare("PRAGMA table_info(alerts)").all().some(column => column.name === "score")) {
      this.db.exec("ALTER TABLE alerts ADD COLUMN score INTEGER");
    }
    this.db.exec("CREATE INDEX IF NOT EXISTS alerts_source_time ON alerts(session_id, source, ts)");
    this.db.exec(`
      INSERT INTO session_totals (session_id, packets, bytes, alerts)
      SELECT s.id,
        (SELECT COALESCE(SUM(packets), 0) FROM traffic WHERE session_id=s.id),
        (SELECT COALESCE(SUM(bytes), 0) FROM traffic WHERE session_id=s.id),
        (SELECT COUNT(*) FROM alerts WHERE session_id=s.id)
      FROM sessions s WHERE NOT EXISTS (SELECT 1 FROM session_totals WHERE session_id=s.id)
    `);
    this.totalInsert = this.db.prepare(`
      INSERT INTO session_totals VALUES (?, ?, ?, ?)
      ON CONFLICT(session_id) DO UPDATE SET
        packets=packets+excluded.packets, bytes=bytes+excluded.bytes, alerts=alerts+excluded.alerts
    `);
    this.trafficInsert = this.db.prepare(`
      INSERT INTO traffic VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(session_id, ts, protocol, source) DO UPDATE SET
        packets=packets+excluded.packets, bytes=bytes+excluded.bytes
    `);
    this.alertInsert = this.db.prepare(
      "INSERT INTO alerts(session_id, ts, rule, source, observed, threshold, score) VALUES (?, ?, ?, ?, ?, ?, ?)",
    );
    this.relatedAlerts = this.db.prepare(`SELECT DISTINCT rule FROM alerts
      WHERE session_id=? AND source=? AND ts>? AND ts<=? AND rule<>?`);
  }

  recoverSessions() {
    const { retention } = this.settings();
    this.transaction(() => {
      this.db.prepare("UPDATE sessions SET ended=? WHERE ended IS NULL").run(now());
      this.cleanup(retention);
    });
  }

  transaction(write) {
    this.db.exec("BEGIN");
    try {
      const result = write();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      try { this.db.exec("ROLLBACK"); } catch { /* SQLite may have rolled back already. */ }
      throw error;
    }
  }

  protectSession(id) {
    this.#protectedSessions.set(id, (this.#protectedSessions.get(id) ?? 0) + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const count = this.#protectedSessions.get(id);
      if (count === 1) this.#protectedSessions.delete(id);
      else this.#protectedSessions.set(id, count - 1);
    };
  }

  cleanup(days) {
    const protectedIds = [...this.#protectedSessions.keys()];
    const exclude = protectedIds.length ? ` AND id NOT IN (${protectedIds.map(() => "?").join(", ")})` : "";
    this.db.prepare("DELETE FROM sessions WHERE ended < ?" + exclude).run(now() - days * 86400, ...protectedIds);
  }

  settings() {
    const row = this.db.prepare("SELECT value FROM settings WHERE id=1").get();
    const config = { ...defaultSettings };
    if (!row) return config;

    const invalid = () => new Error("Stored settings are invalid. Restore a valid database backup before starting Wire.");
    let saved;
    try { saved = JSON.parse(row.value); }
    catch { throw invalid(); }
    if (!saved || typeof saved !== "object" || Array.isArray(saved)) throw invalid();
    for (const [key, max] of Object.entries(limits)) {
      if (!Object.hasOwn(saved, key)) continue;
      const value = saved[key];
      const min = settingMinimum(key);
      if (!Number.isInteger(value) || value < min || value > max) throw invalid();
      config[key] = value;
    }
    if (Object.hasOwn(saved, "demoPace")) {
      if (typeof saved.demoPace !== "string" || !Object.hasOwn(demoPaceIntervals, saved.demoPace)) throw invalid();
      config.demoPace = saved.demoPace;
    }
    if (Object.hasOwn(saved, "sound")) {
      if (typeof saved.sound !== "boolean") throw invalid();
      config.sound = saved.sound;
    }
    return config;
  }

  saveSettings(config) {
    this.transaction(() => {
      this.db.prepare("INSERT OR REPLACE INTO settings VALUES (1, ?)").run(JSON.stringify(config));
      this.cleanup(config.retention);
    });
  }

  start(mode, retention) {
    return this.transaction(() => {
      this.cleanup(retention);
      return Number(this.db.prepare("INSERT INTO sessions (mode, started) VALUES (?, ?)").run(mode, now()).lastInsertRowid);
    });
  }

  finish(id) {
    this.db.prepare("UPDATE sessions SET ended=? WHERE id=?").run(now(), id);
  }

  writeBatch(id, traffic, alerts) {
    if (!traffic.length && !alerts.length) return;
    this.transaction(() => {
      let packets = 0;
      let bytes = 0;
      for (const row of traffic) {
        this.trafficInsert.run(id, ...row);
        packets += row[3];
        bytes += row[4];
      }
      if (alerts.length) {
        const config = this.settings();
        for (const [ts, rule, source, observed, threshold] of [...alerts].sort((a, b) => a[0] - b[0])) {
          const related = this.relatedAlerts.all(id, source, ts - 60, ts, rule)
            .filter(row => Object.hasOwn(scoreKeys, row.rule)).length;
          this.alertInsert.run(id, ts, rule, source, observed, threshold, scoreAlert(rule, observed, threshold, config, related));
        }
      }
      this.totalInsert.run(id, packets, bytes, alerts.length);
    });
  }

  clearSessions() {
    return Number(this.db.prepare("DELETE FROM sessions").run().changes);
  }

  sessions() {
    return this.db.prepare(`
      SELECT s.*, COALESCE(t.packets, 0) AS packets, COALESCE(t.bytes, 0) AS bytes,
        COALESCE(t.alerts, 0) AS alerts
      FROM sessions s LEFT JOIN session_totals t ON t.session_id=s.id
      ORDER BY s.id DESC LIMIT 500
    `).all();
  }

  alerts(after) {
    const query = "SELECT a.*, s.mode FROM alerts a JOIN sessions s ON s.id=a.session_id";
    const rows = after === null
      ? this.db.prepare(query + " ORDER BY a.id DESC LIMIT 200").all()
      : this.db.prepare(query + " WHERE a.id>? ORDER BY a.id ASC LIMIT 200").all(after);
    return rows.map(shapeAlert);
  }

  session(id) {
    const session = this.db.prepare("SELECT * FROM sessions WHERE id=?").get(id);
    if (!session) throw new ApiError(404, "Session not found.");
    return session;
  }

  summary(id, span, recent) {
    const session = this.session(id);
    const sessionStart = Math.floor(session.started);
    const end = Math.max(sessionStart, Math.floor(session.ended ?? now()));
    const start = span === "minute" ? Math.max(sessionStart, end - 59) : sessionStart;
    const bucket = Math.max(1, Math.ceil((end - start + 1) / 120));
    const filter = " FROM traffic WHERE session_id=? AND ts BETWEEN ? AND ?";
    const args = [id, start, end];
    const total = this.db.prepare("SELECT COALESCE(SUM(packets),0) AS packets, COALESCE(SUM(bytes),0) AS bytes" + filter).get(...args);
    const protocols = this.db.prepare("SELECT protocol, SUM(packets) AS packets" + filter +
      " GROUP BY protocol ORDER BY packets DESC").all(...args);
    const sources = this.db.prepare("SELECT source, SUM(packets) AS packets, SUM(bytes) AS bytes" + filter +
      " GROUP BY source ORDER BY packets DESC, source LIMIT 10").all(...args);
    const timeline = this.db.prepare(`
      SELECT (? + CAST((ts - ?) / ? AS INTEGER) * ?) AS ts, SUM(packets) AS packets, SUM(bytes) AS bytes
      ${filter} GROUP BY 1 ORDER BY 1
    `).all(start, start, bucket, bucket, ...args);
    const alertFilter = " FROM alerts WHERE session_id=? AND ts>=? AND ts<?";
    const alertArgs = [id, start, end + 1];
    const findings = this.db.prepare("SELECT *" + alertFilter + " ORDER BY id DESC LIMIT 200").all(...alertArgs);
    const alertCount = this.db.prepare("SELECT COUNT(*) AS count" + alertFilter).get(...alertArgs).count;
    return {
      session, ...total, protocols, sources, timeline, start, end, bucket, alert_count: alertCount,
      elapsed: Math.max(1, end - start + 1),
      alerts: findings.map(row => shapeAlert({ ...row, mode: session.mode })),
      recent: recent.filter(packet => packet.ts >= start && packet.ts < end + 1),
    };
  }

  *export(id, session) {
    yield csvRow(["Session", id, "Mode", session.mode, "Started (Unix)", session.started, "Ended (Unix)", session.ended]);
    yield csvRow([]);
    yield csvRow(["Second (Unix)", "Protocol", "Source", "Packets", "Bytes"]);
    const traffic = "SELECT rowid AS cursor, ts, protocol, source, packets, bytes FROM traffic WHERE session_id=?";
    for (const row of exportRows(this.db, traffic, id)) {
      yield csvRow([row.ts, row.protocol, row.source, row.packets, row.bytes]);
    }
    yield csvRow([]);
    yield csvRow(["Alert time (Unix)", "Rule", "Source", "Observed", "Threshold", "Risk score"]);
    const alerts = "SELECT rowid AS cursor, ts, rule, source, observed, threshold, score FROM alerts WHERE session_id=?";
    for (const row of exportRows(this.db, alerts, id)) {
      yield csvRow([row.ts, row.rule, row.source, row.observed, row.threshold, row.score ?? scoreAlert(row.rule, row.observed, row.threshold)]);
    }
  }
}
