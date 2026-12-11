import crypto from 'node:crypto';
import express from 'express';
import {
  db,
  SEVERITIES,
  INCIDENT_STATUSES,
  TASK_STATUSES,
  PRIORITIES,
  createWorkspace,
  createUser,
  verifyPassword,
  randomKey,
  createIncident,
  getIncident,
  listIncidents,
  updateIncident,
  deleteIncident,
  addTask,
  getTask,
  updateTask,
  deleteTask,
  addTimeline,
  publicIncidents
} from './db.js';

const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const COOKIE = 'op_session';
const WEEK = 7 * 24 * 3600;

const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  })[c]);

const fmt = (iso) =>
  iso ? `${String(iso).slice(0, 16).replace('T', ' ')} UTC` : '';

const label = (s) => String(s).replace('_', ' ');

const baseUrl = (req) =>
  process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`;

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const mac = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  return `${body}.${mac}`;
}

function unsign(token) {
  const [body, mac] = String(token || '').split('.');
  if (!body || !mac) return null;

  const expected = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  const a = Buffer.from(mac);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString());
    return data.exp > Date.now() / 1000 ? data : null;
  } catch {
    return null;
  }
}

function readCookie(req, name) {
  const raw = req.headers.cookie || '';

  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }

  return null;
}

function setSession(req, res, userId) {
  const token = sign({
    uid: userId,
    exp: Math.floor(Date.now() / 1000) + WEEK
  });

  const secure = req.secure ? '; Secure' : '';

  res.setHeader(
    'Set-Cookie',
    `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${WEEK}${secure}`
  );
}

function clearSession(res) {
  res.setHeader(
    'Set-Cookie',
    `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`
  );
}

const attempts = new Map();

function tooManyAttempts(ip) {
  const rec = attempts.get(ip) || {
    n: 0,
    reset: Date.now() + 15 * 60 * 1000
  };

  if (Date.now() > rec.reset) {
    rec.n = 0;
    rec.reset = Date.now() + 15 * 60 * 1000;
  }

  rec.n += 1;
  attempts.set(ip, rec);

  return rec.n > 20;
}

function asyncRoute(handler) {
  return (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

const auth = asyncRoute(async (req, res, next) => {
  const data = unsign(readCookie(req, COOKIE));

  if (!data) return res.redirect('/login');

  const userResult = await db.query(
    'SELECT * FROM users WHERE id = $1',
    [data.uid]
  );

  const user = userResult.rows[0];

  if (!user) return res.redirect('/login');

  const workspaceResult = await db.query(
    'SELECT * FROM workspaces WHERE id = $1',
    [user.workspace_id]
  );

  const workspace = workspaceResult.rows[0];

  if (!workspace) return res.redirect('/login');

  req.user = user;
  req.ws = workspace;

  next();
});

const CSS = `
:root{--bg:#f2f3ef;--card:#fff;--ink:#1a1f24;--mut:#69727c;--line:#dfe2dc;--brand:#0f6b6b;--brand-ink:#fff;--sev1:#c4281c;--sev2:#d9680f;--sev3:#b58a00;--sev4:#5b7c99;--good:#1f7a4d;--field:#fbfbf9}
@media (prefers-color-scheme:dark){:root{--bg:#101315;--card:#171b1e;--ink:#e8eaec;--mut:#98a1aa;--line:#2a3035;--brand:#38b2ac;--brand-ink:#08201f;--sev1:#ff6b5e;--sev2:#ff9a4a;--sev3:#e5b933;--sev4:#8fb0cc;--good:#4cc38a;--field:#121618}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--brand)}
.wrap{max-width:980px;margin:0 auto;padding:20px 16px 64px}
header.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:24px}
header.top .brand{font-weight:700;font-size:18px;letter-spacing:-.01em;text-decoration:none;color:var(--ink)}
header.top nav{display:flex;gap:14px;align-items:center;font-size:14px}
h1{font-size:26px;letter-spacing:-.02em;margin:0 0 6px}
h2{font-size:16px;margin:28px 0 10px}
.mut{color:var(--mut)}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px}
.stats{display:flex;gap:28px;flex-wrap:wrap;margin:16px 0 4px}
.stats b{display:block;font-size:28px;letter-spacing:-.02em}
.stats span{color:var(--mut);font-size:13px}
label{display:block;font-size:13px;color:var(--mut);margin:10px 0 4px}
input,select,textarea{width:100%;font:inherit;color:var(--ink);background:var(--field);border:1px solid var(--line);border-radius:6px;padding:8px 10px}
textarea{min-height:90px;resize:vertical}
input:focus,select:focus,textarea:focus,button:focus-visible,a:focus-visible{outline:2px solid var(--brand);outline-offset:1px}
button,.btn{font:inherit;font-weight:600;cursor:pointer;border:1px solid var(--brand);background:var(--brand);color:var(--brand-ink);border-radius:6px;padding:8px 14px;text-decoration:none;display:inline-block}
button.ghost,.btn.ghost{background:transparent;color:var(--brand)}
button.danger{background:transparent;color:var(--sev1);border-color:var(--sev1)}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.inc{display:grid;grid-template-columns:1fr auto;gap:4px 16px;padding:14px 16px;border-left:5px solid var(--sev4);background:var(--card);border:1px solid var(--line);border-left-width:5px;border-radius:8px;margin-bottom:10px;text-decoration:none;color:var(--ink)}
.inc.SEV1{border-left-color:var(--sev1)}.inc.SEV2{border-left-color:var(--sev2)}.inc.SEV3{border-left-color:var(--sev3)}.inc.SEV4{border-left-color:var(--sev4)}
.inc.resolved{opacity:.65}
.inc .t{font-weight:600}
.pill{display:inline-block;font-size:12px;font-weight:600;padding:1px 8px;border-radius:99px;border:1px solid var(--line);color:var(--mut)}
.pill.live{color:var(--good);border-color:var(--good)}
.sev{font-weight:700;font-size:12px}
.sev.SEV1{color:var(--sev1)}.sev.SEV2{color:var(--sev2)}.sev.SEV3{color:var(--sev3)}.sev.SEV4{color:var(--sev4)}
.task{display:grid;grid-template-columns:2fr 1.2fr 1fr 1fr auto;gap:8px;align-items:end;padding:10px 0;border-bottom:1px solid var(--line)}
.task:last-child{border-bottom:0}
.task label{margin:0 0 3px;font-size:12px}
.task .acts{display:flex;gap:6px}
.tl{list-style:none;margin:0;padding:0}
.tl li{padding:8px 0 8px 14px;border-left:2px solid var(--line);margin-left:4px}
.tl small{color:var(--mut);display:block}
.url{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.note{font-size:13px;color:var(--mut);margin:6px 0 0}
.err{background:color-mix(in srgb,var(--sev1) 12%,transparent);border:1px solid var(--sev1);border-radius:6px;padding:8px 12px;margin-bottom:12px}
.banner{padding:18px 20px;border-radius:8px;font-weight:600;font-size:18px;border:1px solid var(--line);background:var(--card);border-left:6px solid var(--good)}
.banner.active{border-left-color:var(--sev2)}
details>summary{cursor:pointer;font-weight:600}
@media (max-width:720px){.task{grid-template-columns:1fr 1fr}.task .acts{grid-column:1/-1}}
`;

function page(title, body, { nav = '', head = '' } = {}) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title>${head}<style>${CSS}</style></head>
<body><div class="wrap">
<header class="top"><a class="brand" href="/">OpsPilot</a><nav>${nav}</nav></header>
${body}
</div></body></html>`;
}

const loggedNav = (ws) =>
  `<a href="/dashboard">Dashboard</a><a href="/status/${esc(ws.slug)}" target="_blank" rel="noopener">Public status page</a>
<form method="post" action="/logout" style="margin:0"><button class="ghost" type="submit">Log out</button></form>`;

const options = (list, current) =>
  list.map((v) => `<option value="${esc(v)}"${v === current ? ' selected' : ''}>${esc(label(v))}</option>`).join('');

const sevBadge = (s) => `<span class="sev ${esc(s)}">${esc(s)}</span>`;

export function mountWeb(app) {
  const form = express.urlencoded({ extended: false, limit: '100kb' });

  app.get('/healthz', (req, res) => res.type('text').send('ok'));

  app.get('/', (req, res) => {
    const data = unsign(readCookie(req, COOKIE));
    if (data) return res.redirect('/dashboard');

    res.send(page(
      'OpsPilot: run incidents from Claude',
      `<h1>Run incidents from a Claude chat.</h1>
<p class="mut" style="max-width:56ch">Tell Claude what broke. It writes the response plan and creates the incident, tasks and owners here.
Your team edits them, tracks status, and customers see a live status page that stays up after the chat ends.</p>
<p><a class="btn" href="/register">Create a workspace</a> <a class="btn ghost" href="/login">Log in</a></p>`
    ));
  });

  const authForm = (kind, error = '') => {
    const isReg = kind === 'register';

    return page(
      isReg ? 'Create workspace' : 'Log in',
      `<div class="card" style="max-width:420px">
<h1>${isReg ? 'Create your workspace' : 'Log in'}</h1>
${error ? `<div class="err">${esc(error)}</div>` : ''}
<form method="post" action="/${kind}">
${isReg ? '<label for="name">Company or team name</label><input id="name" name="name" required maxlength="80">' : ''}
<label for="email">Email</label><input id="email" name="email" type="email" required autocomplete="email">
<label for="password">Password${isReg ? ' (8+ characters)' : ''}</label>
<input id="password" name="password" type="password" required minlength="${isReg ? 8 : 1}" autocomplete="${isReg ? 'new-password' : 'current-password'}">
<p><button type="submit">${isReg ? 'Create workspace' : 'Log in'}</button></p>
</form>
<p class="note">${isReg ? 'Already have a workspace? <a href="/login">Log in</a>' : 'New here? <a href="/register">Create a workspace</a>'}</p>
</div>`
    );
  };

  app.get('/login', (req, res) => res.send(authForm('login')));
  app.get('/register', (req, res) => res.send(authForm('register')));

  app.post('/login', form, asyncRoute(async (req, res) => {
    if (tooManyAttempts(req.ip)) {
      return res.status(429).send(authForm('login', 'Too many attempts. Try again in 15 minutes.'));
    }

    const email = String(req.body.email || '').trim().toLowerCase();

    const result = await db.query(
      'SELECT * FROM users WHERE email = $1',
      [email]
    );

    const user = result.rows[0];

    if (!user || !verifyPassword(String(req.body.password || ''), user.pass_hash)) {
      return res.status(401).send(authForm('login', 'Wrong email or password.'));
    }

    setSession(req, res, user.id);
    res.redirect(303, '/dashboard');
  }));

  app.post('/register', form, asyncRoute(async (req, res) => {
    if (tooManyAttempts(req.ip)) {
      return res.status(429).send(authForm('register', 'Too many attempts. Try again later.'));
    }

    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      return res.status(400).send(authForm('register', 'Enter a team name and a valid email.'));
    }

    if (password.length < 8) {
      return res.status(400).send(authForm('register', 'Use a password with at least 8 characters.'));
    }

    const existing = await db.query(
      'SELECT 1 FROM users WHERE email = $1',
      [email]
    );

    if (existing.rowCount) {
      return res.status(409).send(authForm('register', 'That email already has a workspace. Log in instead.'));
    }

    const ws = await createWorkspace(name);
    const uid = await createUser(ws.id, email, password);

    setSession(req, res, uid);
    res.redirect(303, '/dashboard');
  }));

  app.post('/logout', (req, res) => {
    clearSession(res);
    res.redirect(303, '/');
  });

  app.get('/dashboard', auth, asyncRoute(async (req, res) => {
    const ws = req.ws;
    const incidents = await listIncidents(ws.id);
    const open = incidents.filter((i) => i.status !== 'resolved');
    const allTasks = incidents.flatMap((i) => i.tasks);
    const openTasks = allTasks.filter((t) => t.status !== 'done').length;
    const mcpUrl = `${baseUrl(req)}/mcp/${ws.mcp_key}`;

    const rows = incidents.length
      ? incidents.map((i) => {
          const done = i.tasks.filter((t) => t.status === 'done').length;

          return `<a class="inc ${esc(i.severity)} ${i.status === 'resolved' ? 'resolved' : ''}" href="/incidents/${i.id}">
<span class="t">${esc(i.title)}</span><span>${sevBadge(i.severity)}</span>
<span class="mut">${esc(label(i.status))}${i.owner ? ` · ${esc(i.owner)}` : ''} · ${done}/${i.tasks.length} tasks done</span>
<span>${i.public ? '<span class="pill live">on status page</span>' : '<span class="pill">internal</span>'}</span>
</a>`;
        }).join('')
      : `<div class="card"><b>No incidents yet.</b><p class="mut" style="margin:4px 0 0">Ask Claude to create one, or use the form below.</p></div>`;

    res.send(page(
      `${ws.name} · OpsPilot`,
      `<h1>${esc(ws.name)}</h1>
<div class="stats">
<div><b>${open.length}</b><span>open incidents</span></div>
<div><b>${openTasks}</b><span>open tasks</span></div>
<div><b>${incidents.length - open.length}</b><span>resolved</span></div>
</div>
<h2>Incidents</h2>
${rows}
<details style="margin-top:18px"><summary>Open an incident manually</summary>
<form class="card" method="post" action="/incidents" style="margin-top:10px">
<div class="row">
<div><label for="n-title">Title</label><input id="n-title" name="title" required maxlength="200"></div>
<div><label for="n-sev">Severity</label><select id="n-sev" name="severity">${options(SEVERITIES, 'SEV3')}</select></div>
<div><label for="n-owner">Owner</label><input id="n-owner" name="owner" maxlength="120"></div>
</div>
<label for="n-sum">Summary</label><textarea id="n-sum" name="summary"></textarea>
<p><button type="submit">Open incident</button></p>
</form></details>
<h2>Connect Claude</h2>
<div class="card">
<p style="margin-top:0">Add this as a custom connector in Claude (Settings, then Connectors, then Add custom connector):</p>
<input class="url" readonly value="${esc(mcpUrl)}" onclick="this.select()" aria-label="MCP connector URL">
<p class="note">Anyone with this URL can create and edit incidents in this workspace. Keep it private.</p>
<form method="post" action="/workspace/rotate-key" onsubmit="return confirm('Disconnect Claude and issue a new URL?')">
<button class="danger" type="submit">Generate a new URL</button></form>
</div>`,
      { nav: loggedNav(ws) }
    ));
  }));

  app.post('/workspace/rotate-key', auth, form, asyncRoute(async (req, res) => {
    await db.query(
      'UPDATE workspaces SET mcp_key = $1 WHERE id = $2',
      [randomKey(), req.ws.id]
    );

    res.redirect(303, '/dashboard');
  }));

  app.post('/incidents', auth, form, asyncRoute(async (req, res) => {
    const inc = await createIncident(
      req.ws.id,
      {
        title: req.body.title,
        severity: req.body.severity,
        summary: req.body.summary,
        owner: req.body.owner
      },
      req.user.email
    );

    res.redirect(303, `/incidents/${inc.id}`);
  }));

  app.get('/incidents/:id', auth, asyncRoute(async (req, res) => {
    const inc = await getIncident(req.ws.id, Number(req.params.id));

    if (!inc) {
      return res.status(404).send(page(
        'Not found',
        '<h1>Incident not found</h1><p><a href="/dashboard">Back to dashboard</a></p>',
        { nav: loggedNav(req.ws) }
      ));
    }

    const statusUrl = `/status/${esc(req.ws.slug)}`;

    const tasks = inc.tasks.map((t) =>
      `<form class="task" method="post" action="/tasks/${t.id}">
<div><label>Task</label><input name="title" value="${esc(t.title)}" required maxlength="300"></div>
<div><label>Assignee</label><input name="assignee" value="${esc(t.assignee)}" maxlength="120"></div>
<div><label>Priority</label><select name="priority">${options(PRIORITIES, t.priority)}</select></div>
<div><label>Status</label><select name="status">${options(TASK_STATUSES, t.status)}</select></div>
<div class="acts"><button type="submit">Save</button><button class="danger" type="submit" formaction="/tasks/${t.id}/delete" formnovalidate>Delete</button></div>
</form>`
    ).join('');

    const timeline = inc.timeline.map((e) =>
      `<li>${esc(e.message)}${e.internal ? ' <span class="pill">internal</span>' : ''}<small>${esc(fmt(e.created_at))} · ${esc(e.author)}</small></li>`
    ).join('');

    res.send(page(
      `${inc.title} · OpsPilot`,
      `<p><a href="/dashboard">&larr; All incidents</a></p>
<h1>${esc(inc.title)}</h1>
<p class="mut">${sevBadge(inc.severity)} · ${esc(label(inc.status))} · opened ${esc(fmt(inc.created_at))}${inc.public ? ` · <a href="${statusUrl}" target="_blank" rel="noopener">live on status page</a>` : ''}</p>
<form class="card" method="post" action="/incidents/${inc.id}">
<label for="title">Title</label><input id="title" name="title" value="${esc(inc.title)}" required maxlength="200">
<div class="row">
<div><label for="severity">Severity</label><select id="severity" name="severity">${options(SEVERITIES, inc.severity)}</select></div>
<div><label for="status">Status</label><select id="status" name="status">${options(INCIDENT_STATUSES, inc.status)}</select></div>
<div><label for="owner">Owner</label><input id="owner" name="owner" value="${esc(inc.owner)}" maxlength="120"></div>
</div>
<label for="summary">Summary and response plan</label><textarea id="summary" name="summary" style="min-height:140px">${esc(inc.summary)}</textarea>
<label for="impact">Impact</label><textarea id="impact" name="impact">${esc(inc.impact)}</textarea>
<label style="display:flex;gap:8px;align-items:center;color:var(--ink)"><input type="checkbox" name="public" value="1" style="width:auto"${inc.public ? ' checked' : ''}> Show on the public status page</label>
<p class="note">The title, status, summary, impact and non-internal timeline updates are public when this is checked. Tasks are never public.</p>
<p><button type="submit">Save changes</button></p>
</form>
<h2>Tasks</h2>
<div class="card">
${tasks || '<p class="mut" style="margin:0">No tasks yet.</p>'}
<form class="task" method="post" action="/incidents/${inc.id}/tasks" style="border-top:1px solid var(--line);margin-top:6px">
<div><label>New task</label><input name="title" required maxlength="300" placeholder="Roll back the 14:05 deploy"></div>
<div><label>Assignee</label><input name="assignee" maxlength="120"></div>
<div><label>Priority</label><select name="priority">${options(PRIORITIES, 'medium')}</select></div>
<div></div>
<div class="acts"><button type="submit">Add task</button></div>
</form>
</div>
<h2>Timeline</h2>
<div class="card">
<form method="post" action="/incidents/${inc.id}/timeline" style="display:flex;gap:8px;margin-bottom:12px">
<input name="message" required maxlength="2000" placeholder="Post an update" aria-label="Timeline update"><button type="submit">Post</button>
</form>
<ul class="tl">${timeline}</ul>
</div>
<form method="post" action="/incidents/${inc.id}/delete" onsubmit="return confirm('Delete this incident and its tasks?')" style="margin-top:28px">
<button class="danger" type="submit">Delete incident</button></form>`,
      { nav: loggedNav(req.ws) }
    ));
  }));

  app.post('/incidents/:id', auth, form, asyncRoute(async (req, res) => {
    const id = Number(req.params.id);
    const b = req.body;

    const inc = await updateIncident(
      req.ws.id,
      id,
      {
        title: b.title,
        severity: b.severity,
        status: b.status,
        owner: b.owner,
        summary: b.summary,
        impact: b.impact,
        public: b.public === '1'
      },
      req.user.email
    );

    if (!inc) return res.status(404).send('Not found');

    res.redirect(303, `/incidents/${id}`);
  }));

  app.post('/incidents/:id/delete', auth, form, asyncRoute(async (req, res) => {
    await deleteIncident(req.ws.id, Number(req.params.id));
    res.redirect(303, '/dashboard');
  }));

  app.post('/incidents/:id/tasks', auth, form, asyncRoute(async (req, res) => {
    const id = Number(req.params.id);

    const task = await addTask(
      req.ws.id,
      id,
      {
        title: req.body.title,
        assignee: req.body.assignee,
        priority: req.body.priority
      },
      req.user.email
    );

    if (!task) return res.status(404).send('Not found');

    res.redirect(303, `/incidents/${id}`);
  }));

  app.post('/incidents/:id/timeline', auth, form, asyncRoute(async (req, res) => {
    const id = Number(req.params.id);

    const added = await addTimeline(
      req.ws.id,
      id,
      req.body.message,
      req.user.email
    );

    if (!added) return res.status(404).send('Not found');

    res.redirect(303, `/incidents/${id}`);
  }));

  app.post('/tasks/:id', auth, form, asyncRoute(async (req, res) => {
    const task = await updateTask(
      req.ws.id,
      Number(req.params.id),
      req.body,
      req.user.email
    );

    if (!task) return res.status(404).send('Not found');

    res.redirect(303, `/incidents/${task.incident_id}`);
  }));

  app.post('/tasks/:id/delete', auth, form, asyncRoute(async (req, res) => {
    const task = await deleteTask(
      req.ws.id,
      Number(req.params.id)
    );

    if (!task) return res.status(404).send('Not found');

    res.redirect(303, `/incidents/${task.incident_id}`);
  }));

  app.get('/status/:slug', asyncRoute(async (req, res) => {
    const result = await db.query(
      'SELECT * FROM workspaces WHERE slug = $1',
      [req.params.slug]
    );

    const ws = result.rows[0];

    if (!ws) {
      return res.status(404).send(page(
        'Not found',
        '<h1>Status page not found</h1>'
      ));
    }

    const incidents = await publicIncidents(ws.id);
    const active = incidents.filter((i) => i.status !== 'resolved');
    const past = incidents.filter((i) => i.status === 'resolved');

    const card = (i) =>
      `<article class="card" style="margin-bottom:12px;border-left:5px solid var(--${i.severity === 'SEV1' ? 'sev1' : i.severity === 'SEV2' ? 'sev2' : i.severity === 'SEV3' ? 'sev3' : 'sev4'})">
<div style="display:flex;justify-content:space-between;gap:12px"><b>${esc(i.title)}</b><span class="pill">${esc(label(i.status))}</span></div>
${i.summary ? `<p style="white-space:pre-wrap;margin:8px 0">${esc(i.summary)}</p>` : ''}
${i.impact ? `<p class="mut" style="margin:0 0 8px"><b>Impact:</b> ${esc(i.impact)}</p>` : ''}
<ul class="tl">${i.timeline.map((e) => `<li>${esc(e.message)}<small>${esc(fmt(e.created_at))}</small></li>`).join('')}</ul>
</article>`;

    res.send(page(
      `${ws.name} status`,
      `<h1>${esc(ws.name)} status</h1>
<div class="banner ${active.length ? 'active' : ''}">${active.length ? `${active.length} active incident${active.length > 1 ? 's' : ''}` : 'All systems operational'}</div>
${active.length ? `<h2>Active</h2>${active.map(card).join('')}` : ''}
${past.length ? `<h2>Past incidents</h2>${past.map(card).join('')}` : ''}
<p class="note">Updated ${esc(fmt(new Date().toISOString()))}. This page refreshes every minute.</p>`,
      { head: '<meta http-equiv="refresh" content="60">' }
    ));
  }));

  app.use((error, req, res, next) => {
    console.error('Web request error:', error);

    if (res.headersSent) return next(error);

    res.status(500).send(
      page('Server error', '<h1>Something went wrong</h1><p>Please try again.</p>')
    );
  });
}