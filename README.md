# AiStrike MCP server

A [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server that gives AI clients
read-only access to your AiStrike alerts, composite alerts, investigations, and knowledge base, and to the
data in the security products connected to AiStrike. It runs on your machine, over stdio, and calls the AiStrike API
with your AiStrike login or API key.

## Usage

### Install

You need [uv](https://docs.astral.sh/uv/getting-started/installation/) and [Git](https://git-scm.com/downloads). Your MCP
client downloads and starts the server itself, so there is nothing else to install.

Add this to the configuration file of your client, with your own settings. It works in Cursor (`~/.cursor/mcp.json`),
Claude Code, Claude Desktop, Gemini CLI, GitHub Copilot, and other clients that use `mcpServers`:

```json
{
  "mcpServers": {
    "AiStrike": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/aistrike-public/mcp", "aistrike-mcp"],
      "env": {
        "AISTRIKE_API_URL": "https://api.acme.aistrike.com",
        "AISTRIKE_USERNAME": "ana@example.com",
        "AISTRIKE_PASSWORD": "your-password",
        "AISTRIKE_TENANT": "your-tenant"
      }
    }
  }
}
```

Codex, in `~/.codex/config.toml`:

```toml
[mcp_servers.AiStrike]
command = "uvx"
args = ["--from", "git+https://github.com/aistrike-public/mcp", "aistrike-mcp"]

[mcp_servers.AiStrike.env]
AISTRIKE_API_URL = "https://api.acme.aistrike.com"
AISTRIKE_USERNAME = "ana@example.com"
AISTRIKE_PASSWORD = "your-password"
AISTRIKE_TENANT = "your-tenant"
```

Before you save the file:

- Replace the example values with your own, or remove `AISTRIKE_TENANT` if you don't need it. The server starts even
  with the example values, so a connected server doesn't mean that your settings are right.
- If you sign in to AiStrike through SSO, use an API key: set `AISTRIKE_API_KEY` in place of the username and password.
- If the file already has other servers, add only the `AiStrike` entry, next to them.
- In JSON, write each setting as `"NAME": "value"`, with a comma between settings. A line like `NAME=value` makes the
  whole file invalid, and your client can then stop loading all of its servers.

If the tools don't appear after you save the file, restart the client. Then ask it to *find the 5 latest alerts*, to check
your settings.

If the client can't find `uvx`, use its full path as the command. `which uvx` shows it, or `where uvx` on Windows.

**The file holds your password or API key in plain text.** Use the configuration file of your own user account, let only
that account read it, and never commit it to a repository.

### Settings

| Variable            | Required                       | Value                                                                  |
|---------------------|--------------------------------|------------------------------------------------------------------------|
| `AISTRIKE_API_URL`  | Yes                            | The address of your AiStrike web app, with `api.` before the host name |
| `AISTRIKE_USERNAME` | Yes, unless you set an API key | Your AiStrike username                                                 |
| `AISTRIKE_PASSWORD` | Yes, unless you set an API key | Your AiStrike password                                                 |
| `AISTRIKE_API_KEY`  | Yes, unless you set a login    | Your AiStrike API key, without the word `Bearer`                       |
| `AISTRIKE_TENANT`   | No                             | The tenant to read. Required when you have access to more than 1       |

With a username and password, the server logs in for you, and logs in again when its access token stops working. If you
also set an API key, the server uses it only when AiStrike rejects the login. The key can belong to another user, with
other permissions.

AiStrike locks an account after 5 failed logins. The server never sends a rejected password again, but each restart is a
new attempt, so correct the password before you restart.

Set `AISTRIKE_TENANT` to `All` to search the alerts of all your tenants. Evidence, threat intelligence, and
the knowledge base need a single tenant: with `All`, AiStrike looks in only one of them.

For example, if you open AiStrike at `https://acme.aistrike.com`, the API URL is
`https://api.acme.aistrike.com`.

ChatGPT connects only to remote MCP servers, so it can't start this one.

### Run with Docker

A container keeps the server apart from the rest of your machine, and has the exact versions of the dependencies in
[`uv.lock`](uv.lock). You need [Docker](https://docs.docker.com/get-started/get-docker/), and it must be running whenever
you use the server. Build the image:

```bash
git clone https://github.com/aistrike-public/mcp.git
docker build -t aistrike-mcp mcp
```

Put your settings in a file that only your own user account can read, such as `/Users/ana/.aistrike.env`, with 1
`NAME=value` on each line and no quotes. Then use this in your client, in place of `command`, `args`, and `env`:

```json
"command": "docker",
"args": ["run", "-i", "--rm", "--env-file", "/Users/ana/.aistrike.env", "aistrike-mcp"]
```

To restrict the container further, add these options after `run`:

```bash
--read-only --cap-drop ALL --security-opt no-new-privileges
```

## Tools

| Tool                      | Result                                                                        |
|---------------------------|-------------------------------------------------------------------------------|
| **Alerts**                |                                                                               |
| `search_alerts`           | A summary of each alert that matches the search                               |
| `get_alert`               | Every field of 1 alert, in AiStrike's common format                           |
| `get_raw_alert`           | The alert as the security product sent it                                     |
| `search_composite_alerts` | A summary of each matching composite alert, which is a group of linked alerts |
| `get_composite_alert`     | 1 composite alert, with a summary of each alert in it                         |
| `list_filter_values`      | The values of a field, to filter alerts or composite alerts by                |
| **Investigations**        | For both alerts and composite alerts                                          |
| `get_investigation`       | AiStrike's latest investigation: conclusion, verdict, summary, and artifacts  |
| `get_investigation_steps` | The steps of an investigation, with the finding of each                       |
| `list_evidence`           | The queries that an investigation ran to collect evidence                     |
| `get_evidence`            | 1 of those queries, with its results                                          |
| **Context**               |                                                                               |
| `get_threat_intelligence` | What threat intelligence sources know about an artifact of an alert           |
| `list_knowledge`          | Your organization's approved playbooks, guidance, and lists, by name          |
| `search_knowledge`        | The entries in them that answer a question or match a value                   |
| **Connected products**    |                                                                               |
| `list_data_sources`       | The data sources that you can search, and the product that holds each one     |
| `list_data_source_fields` | The fields of a data source                                                   |
| `list_data_source_values` | The most common values of a field, with their counts                          |
| `search_data_sources`     | The results of a query over 1 or more data sources                            |

For example, ask your client:

- *Find the critical alerts of the last 24 hours, and show me the evidence behind AiStrike's verdict on
  the newest one.*
- *Is this alert part of a larger attack?*
- *Is the file hash in this alert known to be malicious, and what does our playbook say to do?*
- *Which hosts connected to 203.0.113.7 this week, in any of our products?*

### Search alerts by any field

`search_alerts` has parameters for the severity, priority, status, product, and time of an alert. Its
`filters` parameter searches by **any other field** that `get_alert` returns, such as `hostname`,
`source_user`, `command_line`, `file_hash`, or `categoryjson.mitre.tactic.name`:

```json
{
  "severities": ["Critical", "High"],
  "hours": 24,
  "filters": [
    {"field": "hostname", "values": ["web-1", "web-2"]},
    {"field": "command_line", "operator": "contains", "values": ["powershell"]}
  ]
}
```

The operators are `equals` (the default), `not_equals`, `contains`, `not_contains`, `starts_with`,
`ends_with`, `gt`, `gte`, `lt`, and `lte`. Only `equals` takes more than 1 value, and only `equals`
works with a field that has dots in its name.

### Search the connected products

`search_data_sources` takes a query in AiStrike's Federated Search Language. The server gives the
[guide to the language](src/aistrike_mcp/reference/query_language.md) to your client, so you can ask in
your own words. These searches use the quota of the products that they search.

AiStrike can also have data sources that look values up in services outside your organization, such as reputation
services or a web search. **This server doesn't list or search those**, so that text in an alert can't make an AI send
your data there.

### Look up threat intelligence

`get_threat_intelligence` takes the ID of an alert and an artifact: an IPv4 address, a domain, or an MD5,
SHA-1, SHA-256, or SHA-512 hash. **AiStrike can send the artifact to services outside your organization**,
as it does when you look at an artifact in the web app. It doesn't look up private addresses. The server doesn't mark
this tool as read-only, so that a client that asks before such tools asks you first. Keep that prompt on.

## Security

- **Read-only.** The server can call only the API endpoints listed in
  [`endpoints.py`](src/aistrike_mcp/api/endpoints.py). None of them changes your data. AiStrike
  stores the answer to a threat intelligence lookup, to use it again.
- **Your permissions apply.** AiStrike checks each request against your user and tenant.
- **Your password and API key stay between you and AiStrike.** The server takes them only from the environment, sends
  them only over HTTPS (or to your own machine), doesn't follow redirects, and leaves them out of logs and
  error messages. The password goes only to the login endpoint.
- **Input is checked before it is sent.** IDs are encoded, so they can't change which endpoint is called,
  and field names can contain only letters, digits, underscores, and dots.
- **Alerts can contain text from attackers**, such as an email subject written to mislead an AI. The
  server tells the client to treat results as data, but no server can guarantee that a model does. Be
  careful when you use this server next to tools that can change things or send data out, and keep
  your client's confirmation prompts on for those tools.
- **Your AI client sees the results.** Alerts can include user names, email addresses, and command
  lines. Use a client and a model provider that your organization allows to process them.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Development

The server is written in Python, on the official [MCP Python
SDK](https://github.com/modelcontextprotocol/python-sdk). [uv](https://docs.astral.sh/uv/) manages
the interpreter and the dependencies.

| Folder                                     | Contents                                                      |
|--------------------------------------------|---------------------------------------------------------------|
| [`tools/`](src/aistrike_mcp/tools)         | What the client sees: the tools and their descriptions        |
| [`api/`](src/aistrike_mcp/api)             | The AiStrike API: the endpoints, the requests, and the errors |
| [`models/`](src/aistrike_mcp/models)       | The data that the tools take and return                       |
| [`reference/`](src/aistrike_mcp/reference) | The guide to the query language                               |

`tools/`, `api/`, and `models/` have 1 module for each area, such as `alerts.py`. To add a tool, add its
endpoint to `api/endpoints.py`, its request to `api/`, and the tool to `tools/`.

```bash
uv run pytest
uv run ruff check
uv run ruff format --check
uv run mypy
```

[pre-commit](https://pre-commit.com) runs the lint, format, and type checks before each commit. Set
it up once per clone:

```bash
pre-commit install
```

## License

[MIT](LICENSE)
