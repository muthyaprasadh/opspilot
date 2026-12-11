# OpsPilot

An incident command center that runs from a Claude chat over MCP. Claude does the thinking and writing. OpsPilot stores it, lets a person edit it, tracks status, and serves a live public status page. There is no AI inside the app: no AI SDKs, no API keys.

## Run locally

```bash
npm install
npm start
```

Open http://localhost:3000. The terminal prints the demo login and the demo MCP URL.

## Deploy (Render, free tier)

1. Push this folder to a GitHub repo.
2. In Render: New, Blueprint, pick the repo (it reads `render.yaml`).
3. Set the two env vars it asks for:
   - `DEMO_MCP_KEY`: a long random string, for example the output of `openssl rand -hex 24`
   - `DEMO_PASSWORD`: the test password you will give the reviewers
4. Optional: set `PUBLIC_URL` to your final https URL so links Claude returns are correct.

Free-tier disk is wiped on every redeploy and restart, so the demo workspace is re-created from the env vars each boot but other data is lost. For anything beyond the assignment, attach a persistent disk and set `DB_PATH` to a path on it.

## Connect Claude

1. Log in to the app with the demo login (`demo@opspilot.app` and your `DEMO_PASSWORD`).
2. Copy the MCP URL from the "Connect Claude" card. It looks like `https://YOUR-APP.onrender.com/mcp/<key>`.
3. In Claude: Settings, Connectors, Add custom connector. Paste the URL and save.
4. In a new chat, enable the OpsPilot connector.

Custom connectors need a Claude plan that supports them. Check your plan if the option is missing.

## Try it

```
Our payment gateway is failing for about 30% of card checkouts since 14:05.
Create an incident response plan, assign the investigation to Engineering,
create three tasks with priorities, and publish it to our status page.
```

Then in the app: change a task's priority, mark one done, post a timeline update, and open the public page at `/status/demo`.

## MCP tools

| Tool | Purpose |
| --- | --- |
| `create_incident` | Open an incident with summary, impact, owner, tasks, optional publish |
| `add_task` | Add a task to an incident |
| `update_task` | Reassign, reprioritize, rename or change task status |
| `update_incident` | Change status, severity, summary, impact or owner |
| `add_timeline_update` | Post an update (public if the incident is published) |
| `list_incidents` | Read current state |
| `publish_status_page` | Publish or unpublish one or all incidents |

## Security notes

- Each workspace has its own secret MCP URL. Anyone holding it can edit that workspace, so it can be regenerated from the dashboard.
- Passwords are hashed with scrypt. Sessions are signed, HttpOnly cookies. All queries are scoped to the logged-in workspace.
- The public page shows only the title, status, summary, impact and non-internal timeline updates of published incidents. Tasks are never public.
