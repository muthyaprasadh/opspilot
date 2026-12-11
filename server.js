import express from 'express';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  db,
  initializeDatabase,
  createWorkspace,
  createUser,
  randomKey
} from './db.js';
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

const baseUrl = (req) =>
  process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`;

app.post('/mcp/:key', express.json({ limit: '1mb' }), async (req, res) => {
  try {
    const result = await db.query(
      'SELECT * FROM workspaces WHERE mcp_key = $1',
      [req.params.key]
    );

    const ws = result.rows[0];

    if (!ws) {
      return res.status(401).json({
        jsonrpc: '2.0',
        error: {
          code: -32001,
          message: 'Unknown connector key'
        },
        id: null
      });
    }

    const server = buildMcpServer(ws, baseUrl(req));

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined
    });

    res.on('close', () => {
      transport.close();
      server.close();
    });

    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (error) {
    console.error('MCP error:', error);

    if (!res.headersSent) {
      res.status(500).json({
        jsonrpc: '2.0',
        error: {
          code: -32603,
          message: 'Internal server error'
        },
        id: null
      });
    }
  }
});

const methodNotAllowed = (req, res) =>
  res.status(405).json({
    jsonrpc: '2.0',
    error: {
      code: -32000,
      message: 'Method not allowed. Use POST.'
    },
    id: null
  });

app.get('/mcp/:key', methodNotAllowed);
app.delete('/mcp/:key', methodNotAllowed);

mountWeb(app);

async function seedDemo() {
  const email = 'demo@opspilot.app';
  const password = process.env.DEMO_PASSWORD || 'demo1234';
  const configuredKey = process.env.DEMO_MCP_KEY || null;

  const existing = await db.query(
    "SELECT * FROM workspaces WHERE slug = 'demo'"
  );

  let ws = existing.rows[0];

  if (!ws) {
    ws = await createWorkspace('Acme Payments', {
      slug: 'demo',
      mcpKey: configuredKey || randomKey()
    });

    await createUser(ws.id, email, password);
  } else if (configuredKey && ws.mcp_key !== configuredKey) {
    await db.query(
      'UPDATE workspaces SET mcp_key = $1 WHERE id = $2',
      [configuredKey, ws.id]
    );

    ws.mcp_key = configuredKey;
  }

  return {
    email,
    password,
    key: ws.mcp_key
  };
}

async function startServer() {
  try {
    await initializeDatabase();

    const demo = await seedDemo();

    const port = Number(process.env.PORT) || 3000;

    app.listen(port, () => {
      const url =
        process.env.PUBLIC_URL || `http://localhost:${port}`;

      console.log(`OpsPilot running on ${url}`);
      console.log('PostgreSQL connected.');
      console.log('Demo workspace initialized.');
    });
  } catch (error) {
    console.error('Failed to start OpsPilot:', error);
    await db.end();
    process.exit(1);
  }
}

process.on('SIGTERM', async () => {
  await db.end();
  process.exit(0);
});

process.on('SIGINT', async () => {
  await db.end();
  process.exit(0);
});

startServer();