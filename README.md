# scp-impact-analyzer

Finds the IAM permissions in Terraform code that AWS service control policies (SCPs) will block,
before the account moves to AWS Control Tower or gets new SCPs. It works offline: no AWS account,
no credentials, no network calls.

| Command | What it does |
|---|---|
| `scp-impact-analyzer DIR --scp PATH` | Check `.tf` files and print a Markdown report |
| `scp-impact-analyzer plan.json --scp PATH` | Check a `terraform show -json` plan |
| `... --format json` or `--sarif FILE` | Write JSON or SARIF for other tools |
| `scp-impact-analyzer --help` | List all options |

## Run

Install [uv](https://docs.astral.sh/uv/), then:

```sh
uv sync
uv run scp-impact-analyzer tests/fixtures/workload --scp examples/scps/control-tower \
  --region us-east-1 --region eu-west-1
```

The exit code is 0 when no finding reaches `--fail-on`, 1 when one does, and 2 for bad input.

The [example SCPs](examples/scps/control-tower) follow the public Control Tower docs. For a real
move, export the SCPs of the target organizational unit and pass those.
[docs/research.md](docs/research.md) compares this tool with others and lists its limits.

## Develop

```sh
uv sync
lefthook install
uv run pytest
uv run ruff check
uv run ruff format --check
uv run ty check
```
