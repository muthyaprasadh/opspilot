import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';

import {
  SEVERITIES,
  INCIDENT_STATUSES,
  TASK_STATUSES,
  PRIORITIES,
  createIncident,
  updateIncident,
  addTask,
  updateTask,
  addTimeline,
  listIncidents,
  getIncident,
  setPublished
} from './db.js';

const ok = (data) => ({
  content: [
    {
      type: 'text',
      text: JSON.stringify(data, null, 2)
    }
  ]
});

const fail = (message) => ({
  isError: true,
  content: [
    {
      type: 'text',
      text: message
    }
  ]
});

const taskInput = z.object({
  title: z.string().describe('Short, actionable task title'),
  assignee: z.string().optional().describe('Person or team responsible'),
  priority: z.enum(PRIORITIES).optional().describe('low, medium, high or critical')
});

export function buildMcpServer(workspace, baseUrl) {
  const ws = workspace;
  const statusUrl = `${baseUrl}/status/${ws.slug}`;
  const incidentUrl = (id) => `${baseUrl}/incidents/${id}`;

  const summarize = (inc) => ({
    id: inc.id,
    title: inc.title,
    severity: inc.severity,
    status: inc.status,
    owner: inc.owner,
    published: !!inc.public,
    summary: inc.summary,
    impact: inc.impact,
    tasks: (inc.tasks || []).map((task) => ({
      id: task.id,
      title: task.title,
      assignee: task.assignee,
      priority: task.priority,
      status: task.status
    })),
    dashboard_url: incidentUrl(inc.id),
    ...(inc.public ? { public_status_page: statusUrl } : {})
  });

  const server = new McpServer({
    name: 'opspilot',
    version: '1.0.0'
  });

  server.registerTool(
    'create_incident',
    {
      title: 'Create incident',
      description:
        'Open a new incident in the OpsPilot workspace. Write the summary and impact yourself, then include the response tasks with assignees and priorities in the same call. Set publish=true to show the incident on the public status page immediately.',
      inputSchema: {
        title: z.string().describe('Short incident title'),
        severity: z.enum(SEVERITIES).describe('SEV1 (critical) to SEV4 (minor)'),
        summary: z.string().describe('What is happening and the response plan'),
        impact: z.string().optional().describe('Who or what is affected'),
        owner: z.string().optional().describe('Incident commander or owning team'),
        status: z.enum(INCIDENT_STATUSES).optional(),
        tasks: z.array(taskInput).optional(),
        publish: z.boolean().optional()
      }
    },
    async (args) => {
      const incident = await createIncident(ws.id, args, 'claude');

      return ok(summarize(incident));
    }
  );

  server.registerTool(
    'add_task',
    {
      title: 'Add task',
      description: 'Add one task to an existing incident.',
      inputSchema: {
        incident_id: z.number().int(),
        title: z.string(),
        assignee: z.string().optional(),
        priority: z.enum(PRIORITIES).optional()
      }
    },
    async ({ incident_id, ...task }) => {
      const createdTask = await addTask(
        ws.id,
        incident_id,
        task,
        'claude'
      );

      if (!createdTask) {
        return fail(`Incident ${incident_id} not found.`);
      }

      const incident = await getIncident(ws.id, incident_id);

      return ok(summarize(incident));
    }
  );

  server.registerTool(
    'update_task',
    {
      title: 'Update task',
      description: 'Change a task: reassign it, change priority, rename it or set its status.',
      inputSchema: {
        task_id: z.number().int(),
        title: z.string().optional(),
        assignee: z.string().optional(),
        priority: z.enum(PRIORITIES).optional(),
        status: z.enum(TASK_STATUSES).optional()
      }
    },
    async ({ task_id, ...patch }) => {
      const task = await updateTask(
        ws.id,
        task_id,
        patch,
        'claude'
      );

      if (!task) {
        return fail(`Task ${task_id} not found.`);
      }

      const incident = await getIncident(
        ws.id,
        task.incident_id
      );

      return ok(summarize(incident));
    }
  );

  server.registerTool(
    'update_incident',
    {
      title: 'Update incident',
      description:
        'Change an incident: status, severity, summary, impact, title or owner. Status and severity changes are added to the timeline automatically.',
      inputSchema: {
        incident_id: z.number().int(),
        title: z.string().optional(),
        severity: z.enum(SEVERITIES).optional(),
        status: z.enum(INCIDENT_STATUSES).optional(),
        summary: z.string().optional(),
        impact: z.string().optional(),
        owner: z.string().optional()
      }
    },
    async ({ incident_id, ...patch }) => {
      const incident = await updateIncident(
        ws.id,
        incident_id,
        patch,
        'claude'
      );

      if (!incident) {
        return fail(`Incident ${incident_id} not found.`);
      }

      return ok(summarize(incident));
    }
  );

  server.registerTool(
    'add_timeline_update',
    {
      title: 'Add timeline update',
      description:
        'Post a status update on the incident timeline. If the incident is published, this update is visible on the public status page, so write it for customers.',
      inputSchema: {
        incident_id: z.number().int(),
        message: z.string().describe('Customer-readable update'),
        author: z.string().optional()
      }
    },
    async ({ incident_id, message, author }) => {
      const added = await addTimeline(
        ws.id,
        incident_id,
        message,
        author || 'claude'
      );

      if (!added) {
        return fail(`Incident ${incident_id} not found or message empty.`);
      }

      const incident = await getIncident(ws.id, incident_id);

      return ok(summarize(incident));
    }
  );

  server.registerTool(
    'list_incidents',
    {
      title: 'List incidents',
      description: 'List incidents with their tasks. Use this to see current state before updating anything.',
      inputSchema: {
        only_open: z.boolean().optional().describe('Hide resolved incidents')
      }
    },
    async ({ only_open }) => {
      let incidents = await listIncidents(ws.id);

      if (only_open) {
        incidents = incidents.filter(
          (incident) => incident.status !== 'resolved'
        );
      }

      return ok({
        count: incidents.length,
        incidents: incidents.map(summarize),
        public_status_page: statusUrl
      });
    }
  );

  server.registerTool(
    'publish_status_page',
    {
      title: 'Publish status page',
      description:
        'Publish or unpublish an incident on the public status page. Omit incident_id to apply to every incident. Returns the public link.',
      inputSchema: {
        incident_id: z.number().int().optional(),
        published: z.boolean().optional().describe('Defaults to true')
      }
    },
    async ({ incident_id, published }) => {
      const flag = published !== false;

      const changed = await setPublished(
        ws.id,
        incident_id,
        flag
      );

      if (incident_id && !changed) {
        return fail(`Incident ${incident_id} not found.`);
      }

      return ok({
        published: flag,
        incidents_changed: changed,
        public_status_page: statusUrl
      });
    }
  );

  return server;
}