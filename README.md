# AiStrike MCP server

A [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server that gives AI clients
read-only access to your AiStrike alerts and investigations. It runs on your machine, over stdio,
and calls the AiStrike API as you.

## Usage

### Build the container image

You need [Docker](https://docs.docker.com/get-started/get-docker/). Build the image:

```bash
docker build -t aistrike-mcp .
```

### Configuration

Put your settings in a file, such as `/Users/ana/.aistrike.env`. Don't put quotes around the values:

```bash
AISTRIKE_API_URL=https://api.acme.aistrike.com
AISTRIKE_USERNAME=ana@example.com
AISTRIKE_PASSWORD=your-password
```

| Variable            | Required                    | Value                                                                      |
|---------------------|-----------------------------|----------------------------------------------------------------------------|
| `AISTRIKE_API_URL`  | Yes                         | The address of your AiStrike web app, with `api.` before the host name     |
| `AISTRIKE_USERNAME` | Yes, unless you set a token | Your AiStrike username                                                     |
| `AISTRIKE_PASSWORD` | Yes, unless you set a token | Your AiStrike password                                                     |
| `AISTRIKE_TOKEN`    | No                          | An AiStrike access token, used instead of the username and password        |
| `AISTRIKE_TENANT`   | No                          | The tenant to read, or `All`. Required when you have access to more than 1 |

For example, if you open AiStrike at `https://acme.aistrike.com`, the API URL is
`https://api.acme.aistrike.com`.

**The file holds your password in plain text, so let only your own user account read it. On macOS and
Linux**:

```bash
chmod 600 /Users/ana/.aistrike.env
```

### Add the MCP server to your harness/client

Then add the server to your MCP client, with the full path of the file. The client starts and stops
the container itself.

#### From the command line

Claude Code:

```bash
claude mcp add --scope user AiStrike -- docker run -i --rm --env-file /Users/ana/.aistrike.env aistrike-mcp
```

Codex:

```bash
codex mcp add AiStrike -- docker run -i --rm --env-file /Users/ana/.aistrike.env aistrike-mcp
```

Gemini CLI:

```bash
gemini mcp add --scope user AiStrike docker -- run -i --rm --env-file /Users/ana/.aistrike.env aistrike-mcp
```

GitHub Copilot CLI:

```bash
copilot mcp add AiStrike -- docker run -i --rm --env-file /Users/ana/.aistrike.env aistrike-mcp
```

#### In a configuration file

Claude Code, Claude Desktop, Gemini CLI, GitHub Copilot, and other clients that use `mcpServers`:

```json
{
  "mcpServers": {
    "AiStrike": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "--env-file", "/Users/ana/.aistrike.env", "aistrike-mcp"]
    }
  }
}
```

Codex, in `~/.codex/config.toml`:

```toml
[mcp_servers.AiStrike]
command = "docker"
args = ["run", "-i", "--rm", "--env-file", "/Users/ana/.aistrike.env", "aistrike-mcp"]
```

ChatGPT connects only to remote MCP servers, so it can't start this one.

## Tools

| Tool                | Result                                                                      |
|---------------------|-----------------------------------------------------------------------------|
| `search_alerts`     | Alerts, optionally filtered by severity and age                             |
| `get_alert`         | Every field of 1 alert                                                      |
| `get_investigation` | AiStrike's latest investigation of an alert: verdict, summary, artifacts    |

## Development

The server is written in Python, on the official [MCP Python
SDK](https://github.com/modelcontextprotocol/python-sdk). [uv](https://docs.astral.sh/uv/) manages
the interpreter and the dependencies.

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
