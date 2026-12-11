import express from 'express';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { db, createWorkspace, createUser, randomKey } from './db.js';
import { buildMcpServer } from './mcp.js';
import { mountWeb } from './web.js';

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});

const baseUrl = (req) => process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`;

// ---------- MCP endpoint (stateless streamable HTTP) ----------
// Each workspace has its own secret key in the URL: /mcp/<key>
app.post('/mcp/:key', express.json({ limit: '1mb' }), async (req, res) => {
  const ws = db.prepare('SELECT * FROM workspaces WHERE mcp_key = ?').get(req.params.key);
  if (!ws) {
    return res.status(401).json({ jsonrpc: '2.0', error: { code: -32001, message: 'Unknown connector key' }, id: null });
  }
  const server = buildMcpServer(ws, baseUrl(req));
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on('close', () => {
    transport.close();
    server.close();
  });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    console.error('MCP error:', err);
    if (!res.headersSent) {
      res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal server error' }, id: null });
    }
  }
});

const methodNotAllowed = (req, res) =>
  res.status(405).json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed. Use POST.' }, id: null });
app.get('/mcp/:key', methodNotAllowed);
app.delete('/mcp/:key', methodNotAllowed);

// ---------- web app ----------
mountWeb(app);

// ---------- demo workspace for reviewers ----------
function seedDemo() {
  const email = 'demo@opspilot.app';
  const password = process.env.DEMO_PASSWORD || 'demo1234';
  const key = process.env.DEMO_MCP_KEY || null;
  let ws = db.prepare("SELECT * FROM workspaces WHERE slug = 'demo'").get();
  if (!ws) {
    ws = createWorkspace('Acme Payments', { slug: 'demo', mcpKey: key || randomKey() });
    createUser(ws.id, email, password);
  } else if (key && ws.mcp_key !== key) {
    db.prepare('UPDATE workspaces SET mcp_key = ? WHERE id = ?').run(key, ws.id);
    ws.mcp_key = key;
  }
  return { email, password, key: ws.mcp_key };
}

const port = Number(process.env.PORT) || 3000;
const demo = seedDemo();
app.listen(port, () => {
  const url = process.env.PUBLIC_URL || `http://localhost:${port}`;
  console.log(`OpsPilot running on ${url}`);
  // Never print demo credentials or the bearer-style MCP URL to deployment logs.
  console.log('Demo workspace initialized. Credentials and MCP URL are available only in the authenticated dashboard.');
});
