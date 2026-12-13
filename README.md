# faultline

Static neuro-symbolic security code review CLI in Python (no Docker or sandbox required).

## Features

- Tree-sitter AST indexing, backward taint slicing, and route/middleware extraction across 12+ languages
- Automated threat modeling, custom sink/entry discovery, and shared auth-helper contract cards
- Parallel multi-engine vulnerability hunting (sink-first, invariants, route-peer, data-layer, lifecycle, resource-DoS, client DOM boundaries, config defaults, secrets/IaC, reachable OSV)
- Z3-assisted adversarial courtroom (Prosecutor vs. Defender -> Judge), variant sweeping, and attack-chain synthesis
- Outputs Markdown (`REPORT.md`), JSON (`findings.json`), and SARIF 2.1.0 (`results.sarif`)

## Install

```bash
uv sync --extra dev
```

## Configuration

Copy `config.example.toml` to `~/.faultline/config.toml` (or run `uv run faultline --init`) and set your OpenAI-compatible `base_url`, `api_key`, and `model`:

```bash
uv run faultline --init
```

## Usage

```bash
# Static analysis & audit plan only (no LLM calls)
uv run faultline /path/to/repo --dry-run

# Full security audit
uv run faultline /path/to/repo

# Resume an interrupted run
uv run faultline /path/to/repo --resume

# Run tests
uv run pytest
```
