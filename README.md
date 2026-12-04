# Aethernewera

Aethernewera is a development orchestration project in the Aethernova monorepo.
Its local runner reads a task configuration, calls the named Python functions
with the supplied arguments, and prints a summary of the run.

## Run a local task

From the repository root, use Bash and Python 3.11+ to run this example.
It uses only the standard library and runs offline without credentials or
services. Load only trusted configurations and Python modules. The runner
imports the module named in the configuration and executes its code with
your user's permissions.

```bash
demo_dir=$(mktemp -d)
cat > "$demo_dir/demo_agent.py" <<'PY'
def echo(message):
    return message
PY
cat > "$demo_dir/request.json" <<'JSON'
{
  "run_id": "readme-echo",
  "agents": [
    {"id": "echo", "callable": "demo_agent:echo", "kwargs": {"message": "hello"}}
  ]
}
JSON
PYTHONPATH="$demo_dir" python agent_mash/tools/cli/run_agents.py \
  --config "$demo_dir/request.json" --print-summary
```

The last line of stdout is a JSON summary. For this request, look for
`"run_id": "readme-echo"`, `"status": "ok"`, and one successful echo result
with a preview of `hello`. The ID labels the run. The CLI does not guarantee
durable result storage or deduplication when a request is repeated.

## Other workspaces in this repository

The local task above runs independently of the product workspaces listed
below and research areas such as `quantum_lab/`, `future-vision/`, and
`core-systems/2roadmap/`. Each workspace may define its own dependencies,
tests, and deployment instructions.

| Path | Purpose |
| --- | --- |
| `core-systems/` | Canonical platform and infrastructure services |
| `backend/` | Main Python API and AI application backend |
| `frontend/` | Main web client |
| `aethernova-web/` | Separate operations/dashboard web application |
| `agent_mash/`, `agents/` | Agent runtime, governance, workforce, and tests |
| `csmarket/`, `reva-studio/`, `telegram_bot/`, `mobile_app/` | Product workspaces |
| `lab-os/` | Laboratory management and security-lab tooling |
| `monitoring/`, `launch/`, `workflows/`, `tools/` | Platform operations |
| `docs/` | Current architecture, policies, reports, and historical documents |
| `archive/recovery-snapshots/` | Read-only recovery snapshots; not active code |

See [Repository structure](docs/architecture/repository-structure.md) for
ownership rules and naming conventions.

## Shared stack development setup

Requirements:

- Python 3.11+
- Node.js 20+
- Docker with Docker Compose

Create local configuration:

```bash
cp .env.example .env
```

Install the root Python and frontend development dependencies:

```bash
python -m venv .venv
python -m pip install -r requirements-dev.txt
npm --prefix frontend ci
```

Run the fast repository and Compose checks:

```bash
python tools/repository_audit.py
docker compose config --quiet
```

Useful commands:

```bash
make help
make test
make lint
make docker-up
make docker-down
```

To start only the shared stack:

```bash
docker compose up --build
```

## Working agreements

- Do not commit `.env` files, credentials, databases, logs, virtual
  environments, dependency directories, or generated build output.
- Use kebab-case for service/workspace directories and snake_case for Python
  import packages.
- Active implementations belong in their canonical directory. Copies,
  emergency snapshots, and superseded drafts belong under `archive/` or
  `docs/legacy/`.
- Each independently deployable component should keep its own README,
  dependency manifest, tests, and deployment configuration.

## Security

The repository previously contained local environment configuration in Git.
Treat any credential that has ever been committed as compromised and rotate it.
Use `.env.example` for variable names and secret-management tooling for actual
values.
