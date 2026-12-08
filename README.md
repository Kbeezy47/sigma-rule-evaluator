# Lightweight Sigma Rule Evaluator

A fast, modular Python detection-as-code engine that parses open-source [Sigma](https://sigmahq.io/) YAML detection rules and evaluates them directly against local **JSON**, **JSONL/NDJSON**, **Windows EVTX**, and **live local process telemetry**.

Built for hands-on SOC engineering, detection testing, and CI rule validation without needing a full SIEM stack.

## Features

- **Sigma YAML Parser & Linter (`validate`)**: Loads single files, directories, or multi-document YAML files and validates required metadata, modifiers, and `detection.condition` expressions.
- **Full Boolean Condition Engine**: Recursive-descent parser supporting `and`, `or`, `not`, nested parentheses, `1 of selection*`, `all of selection*`, `1 of them`, and `all of them`.
- **Core Sigma Field Modifiers**:
  - Default case-insensitive exact matching with `*` and `?` wildcards
  - `contains`, `startswith`, `endswith`, `all`, `cased`
  - `re` (regular expressions)
  - `cidr` (IPv4/IPv6 network matching)
  - `base64` and `base64offset`
  - `windash` (normalizes Windows `-` and `/` CLI flags)
  - `gt`, `gte`, `lt`, `lte`, and `exists`
- **Multiple Telemetry Sources**:
  - JSON objects, JSON arrays, and JSONL/NDJSON streams (automatically normalizes nested Windows/Sysmon `Event.EventData` and Elastic `winlog.event_data` envelopes)
  - Binary Windows `.evtx` files via `python-evtx`
  - **Live Windows Process Telemetry (`live`)** via `Get-CimInstance Win32_Process` (with POSIX `ps` fallback)
- **SOC Triage Reporters**: Terminal summary cards, JSON, CSV, and Markdown triage reports, plus `--fail-on-match` exit codes for CI pipelines.

## Quick Start

```powershell
# 1. Activate the virtual environment
.\.venv\Scripts\Activate.ps1

# 2. Validate the starter Sigma rule pack
python -m sigma_eval validate rules/

# 3. List loaded rules and MITRE ATT&CK mappings
python -m sigma_eval list-rules rules/

# 4. Evaluate starter rules against sample Sysmon process creation telemetry
python -m sigma_eval scan -r rules/ -l sample_logs/sysmon_process_creation.jsonl --category process_creation

# 5. Evaluate network rules against sample JSON network telemetry
python -m sigma_eval scan -r rules/ -l sample_logs/network_events.json --category network_connection

# 6. Export a Markdown SOC triage report
python -m sigma_eval scan -r rules/ -l sample_logs/sysmon_process_creation.jsonl -f markdown -o report.md

# 7. Snapshot live running processes on your machine and scan them
python -m sigma_eval live -r rules/
```

## Project Layout

```text
sigma-rule-evaluator/
├── sigma_eval/
│   ├── __init__.py       # Public Python API
│   ├── __main__.py       # `python -m sigma_eval` entry point
│   ├── cli.py            # CLI subcommands: scan, live, validate, list-rules
│   ├── condition.py      # Recursive-descent Sigma condition parser/evaluator
│   ├── engine.py         # Core SigmaEngine evaluation loop & explainability
│   ├── loaders.py        # JSON, JSONL, EVTX, and live process telemetry loaders
│   ├── models.py         # SigmaRule, LogSource, MatchResult, EvaluationSummary
│   ├── modifiers.py      # Sigma field modifiers (wildcards, re, cidr, base64, windash, etc.)
│   ├── parser.py         # YAML loader and static rule validator
│   └── reporters.py      # Terminal, JSON, CSV, and Markdown reporters
├── rules/                # Starter Sigma YAML detection rules (6 rules)
├── sample_logs/          # Sample Sysmon JSONL & network JSON telemetry
├── tests/                # Pytest suite
├── pyproject.toml
└── requirements.txt
```

## Running Tests

```powershell
pytest -v
```
