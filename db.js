import Database from 'better-sqlite3';
import crypto from 'node:crypto';

export const SEVERITIES = ['SEV1', 'SEV2', 'SEV3', 'SEV4'];
export const INCIDENT_STATUSES = ['investigating', 'identified', 'monitoring', 'resolved'];
export const TASK_STATUSES = ['todo', 'in_progress', 'done'];
export const PRIORITIES = ['low', 'medium', 'high', 'critical'];

export const db = new Database(process.env.DB_PATH || 'opspilot.db');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS workspaces (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  mcp_key TEXT UNIQUE NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  email TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'SEV3',
  status TEXT NOT NULL DEFAULT 'investigating',
  summary TEXT NOT NULL DEFAULT '',
  impact TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  public INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolved_at TEXT
);
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  assignee TEXT NOT NULL DEFAULT '',
  priority TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'todo',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS timeline (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  message TEXT NOT NULL,
  author TEXT NOT NULL DEFAULT 'system',
  internal INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_ws ON incidents(workspace_id);
CREATE INDEX IF NOT EXISTS idx_tasks_inc ON tasks(incident_id);
CREATE INDEX IF NOT EXISTS idx_timeline_inc ON timeline(incident_id);
`);

// ---------- helpers ----------
export const now = () => new Date().toISOString();
export const randomKey = (bytes = 24) => crypto.randomBytes(bytes).toString('hex');
const clean = (v, max) => String(v ?? '').trim().slice(0, max);
const oneOf = (v, list, fallback) => (list.includes(v) ? v : fallback);

// ---------- workspaces and users ----------
export function slugify(name) {
  return (
    String(name).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'team'
  );
}

export function createWorkspace(name, { mcpKey, slug } = {}) {
  let base = slug || slugify(name);
  let finalSlug = base;
  while (db.prepare('SELECT 1 FROM workspaces WHERE slug = ?').get(finalSlug)) {
    finalSlug = `${base}-${randomKey(2)}`;
  }
  const info = db
    .prepare('INSERT INTO workspaces (slug, name, mcp_key, created_at) VALUES (?, ?, ?, ?)')
    .run(finalSlug, clean(name, 80) || 'My team', mcpKey || randomKey(), now());
  return db.prepare('SELECT * FROM workspaces WHERE id = ?').get(info.lastInsertRowid);
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `${salt.toString('hex')}:${hash.toString('hex')}`;
}

export function verifyPassword(password, stored) {
  const [saltHex, hashHex] = String(stored).split(':');
  if (!saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(expected, actual);
}

export function createUser(workspaceId, email, password) {
  const info = db
    .prepare('INSERT INTO users (workspace_id, email, pass_hash, created_at) VALUES (?, ?, ?, ?)')
    .run(workspaceId, email.toLowerCase(), hashPassword(password), now());
  return info.lastInsertRowid;
}

// ---------- incidents ----------
function addTimelineRaw(incidentId, message, author = 'system', internal = 0) {
  db.prepare(
    'INSERT INTO timeline (incident_id, message, author, internal, created_at) VALUES (?, ?, ?, ?, ?)'
  ).run(incidentId, clean(message, 2000), clean(author, 80) || 'system', internal ? 1 : 0, now());
}

export function getIncident(wsId, id) {
  const inc = db.prepare('SELECT * FROM incidents WHERE id = ? AND workspace_id = ?').get(id, wsId);
  if (!inc) return null;
  inc.tasks = db.prepare('SELECT * FROM tasks WHERE incident_id = ? ORDER BY id').all(id);
  inc.timeline = db.prepare('SELECT * FROM timeline WHERE incident_id = ? ORDER BY id DESC').all(id);
  return inc;
}

export function listIncidents(wsId) {
  const incidents = db
    .prepare('SELECT * FROM incidents WHERE workspace_id = ? ORDER BY (status = \'resolved\'), updated_at DESC')
    .all(wsId);
  const tasks = db
    .prepare(
      'SELECT t.* FROM tasks t JOIN incidents i ON i.id = t.incident_id WHERE i.workspace_id = ? ORDER BY t.id'
    )
    .all(wsId);
  const byInc = new Map();
  for (const t of tasks) {
    if (!byInc.has(t.incident_id)) byInc.set(t.incident_id, []);
    byInc.get(t.incident_id).push(t);
  }
  for (const i of incidents) i.tasks = byInc.get(i.id) || [];
  return incidents;
}

export function createIncident(wsId, input, author = 'claude') {
  const run = db.transaction(() => {
    const ts = now();
    const status = oneOf(input.status, INCIDENT_STATUSES, 'investigating');
    const info = db
      .prepare(
        `INSERT INTO incidents (workspace_id, title, severity, status, summary, impact, owner, public, created_at, updated_at, resolved_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        wsId,
        clean(input.title, 200) || 'Untitled incident',
        oneOf(input.severity, SEVERITIES, 'SEV3'),
        status,
        clean(input.summary, 4000),
        clean(input.impact, 2000),
        clean(input.owner, 120),
        input.publish ? 1 : 0,
        ts,
        ts,
        status === 'resolved' ? ts : null
      );
    const id = Number(info.lastInsertRowid);
    addTimelineRaw(id, 'Incident opened', author);
    for (const t of input.tasks || []) addTaskRaw(id, t);
    return id;
  });
  return getIncident(wsId, run());
}

export function updateIncident(wsId, id, patch, author = 'system') {
  const inc = getIncident(wsId, id);
  if (!inc) return null;
  const next = {
    title: patch.title !== undefined ? clean(patch.title, 200) || inc.title : inc.title,
    severity: patch.severity !== undefined ? oneOf(patch.severity, SEVERITIES, inc.severity) : inc.severity,
    status: patch.status !== undefined ? oneOf(patch.status, INCIDENT_STATUSES, inc.status) : inc.status,
    summary: patch.summary !== undefined ? clean(patch.summary, 4000) : inc.summary,
    impact: patch.impact !== undefined ? clean(patch.impact, 2000) : inc.impact,
    owner: patch.owner !== undefined ? clean(patch.owner, 120) : inc.owner,
    public: patch.public !== undefined ? (patch.public ? 1 : 0) : inc.public
  };
  const ts = now();
  let resolvedAt = inc.resolved_at;
  if (next.status === 'resolved' && inc.status !== 'resolved') resolvedAt = ts;
  if (next.status !== 'resolved') resolvedAt = null;
  db.prepare(
    `UPDATE incidents SET title=@title, severity=@severity, status=@status, summary=@summary, impact=@impact,
     owner=@owner, public=@public, updated_at=@updated_at, resolved_at=@resolved_at
     WHERE id=@id AND workspace_id=@ws`
  ).run({ ...next, updated_at: ts, resolved_at: resolvedAt, id, ws: wsId });
  if (next.status !== inc.status) addTimelineRaw(id, `Status changed to ${next.status}`, author);
  if (next.severity !== inc.severity) addTimelineRaw(id, `Severity changed to ${next.severity}`, author);
  return getIncident(wsId, id);
}

export function deleteIncident(wsId, id) {
  return db.prepare('DELETE FROM incidents WHERE id = ? AND workspace_id = ?').run(id, wsId).changes > 0;
}

export function setPublished(wsId, incidentId, published) {
  const flag = published ? 1 : 0;
  if (incidentId) {
    return db
      .prepare('UPDATE incidents SET public = ?, updated_at = ? WHERE id = ? AND workspace_id = ?')
      .run(flag, now(), incidentId, wsId).changes;
  }
  return db
    .prepare('UPDATE incidents SET public = ?, updated_at = ? WHERE workspace_id = ?')
    .run(flag, now(), wsId).changes;
}

// ---------- tasks ----------
function addTaskRaw(incidentId, t) {
  const ts = now();
  const info = db
    .prepare(
      'INSERT INTO tasks (incident_id, title, assignee, priority, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    )
    .run(
      incidentId,
      clean(t.title, 300) || 'Untitled task',
      clean(t.assignee, 120),
      oneOf(t.priority, PRIORITIES, 'medium'),
      oneOf(t.status, TASK_STATUSES, 'todo'),
      ts,
      ts
    );
  return Number(info.lastInsertRowid);
}

export function addTask(wsId, incidentId, t, author = 'system') {
  const inc = db.prepare('SELECT id FROM incidents WHERE id = ? AND workspace_id = ?').get(incidentId, wsId);
  if (!inc) return null;
  const id = addTaskRaw(incidentId, t);
  db.prepare('UPDATE incidents SET updated_at = ? WHERE id = ?').run(now(), incidentId);
  addTimelineRaw(incidentId, `Task added: ${clean(t.title, 120)}`, author, 1);
  return db.prepare('SELECT * FROM tasks WHERE id = ?').get(id);
}

export function getTask(wsId, taskId) {
  return db
    .prepare(
      'SELECT t.* FROM tasks t JOIN incidents i ON i.id = t.incident_id WHERE t.id = ? AND i.workspace_id = ?'
    )
    .get(taskId, wsId);
}

export function updateTask(wsId, taskId, patch, author = 'system') {
  const t = getTask(wsId, taskId);
  if (!t) return null;
  const next = {
    title: patch.title !== undefined ? clean(patch.title, 300) || t.title : t.title,
    assignee: patch.assignee !== undefined ? clean(patch.assignee, 120) : t.assignee,
    priority: patch.priority !== undefined ? oneOf(patch.priority, PRIORITIES, t.priority) : t.priority,
    status: patch.status !== undefined ? oneOf(patch.status, TASK_STATUSES, t.status) : t.status
  };
  const ts = now();
  db.prepare(
    'UPDATE tasks SET title=@title, assignee=@assignee, priority=@priority, status=@status, updated_at=@ts WHERE id=@id'
  ).run({ ...next, ts, id: taskId });
  db.prepare('UPDATE incidents SET updated_at = ? WHERE id = ?').run(ts, t.incident_id);
  if (next.status !== t.status) addTimelineRaw(t.incident_id, `Task "${next.title}" marked ${next.status}`, author, 1);
  return db.prepare('SELECT * FROM tasks WHERE id = ?').get(taskId);
}

export function deleteTask(wsId, taskId) {
  const t = getTask(wsId, taskId);
  if (!t) return null;
  db.prepare('DELETE FROM tasks WHERE id = ?').run(taskId);
  return t;
}

// ---------- timeline ----------
export function addTimeline(wsId, incidentId, message, author, internal = 0) {
  const inc = db.prepare('SELECT id FROM incidents WHERE id = ? AND workspace_id = ?').get(incidentId, wsId);
  if (!inc || !clean(message, 2000)) return null;
  addTimelineRaw(incidentId, message, author, internal);
  db.prepare('UPDATE incidents SET updated_at = ? WHERE id = ?').run(now(), incidentId);
  return true;
}

// ---------- public status page ----------
export function publicIncidents(wsId) {
  const incidents = db
    .prepare('SELECT * FROM incidents WHERE workspace_id = ? AND public = 1 ORDER BY created_at DESC LIMIT 30')
    .all(wsId);
  for (const i of incidents) {
    i.timeline = db.prepare('SELECT * FROM timeline WHERE incident_id = ? AND internal = 0 ORDER BY id DESC').all(i.id);
  }
  return incidents;
}
