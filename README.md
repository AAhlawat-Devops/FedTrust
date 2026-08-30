# FedTrust — Trust-Gap Detection for AWS-GCP Federated Identity
Note - This project was primarily developed on my local machine. The github repo was created and updated later to share the final implementation for dissertation submission. The commit history does not reflect the full development process.

A rule-based detection tool that analyses federated identity configurations
(AWS IAM trust policies and GCP Workload Identity Federation provider
configurations) and identifies trust-gap misconfigurations across five
analytical dimensions:

1. **Claim Integrity** — token claims and their validation
2. **Privilege Alignment** — effective permissions of federated principals
3. **Session Lifecycle** — token and session validity windows
4. **Token Replay** — bearer token replay-ability
5. **Misconfiguration Surface** — common misconfiguration patterns

This is the practical artefact for the MSc dissertation
*"Trust Gaps in Multi-Cloud Identity Federation"* (ATU, 2026).

## Installation

FedTrust requires Python 3.10 or later. It has no external dependencies.

```bash
git clone <repository>
cd fedtrust
pip install -e .
```

Or to run without installing:

```bash
PYTHONPATH=src python -m fedtrust --help
```

## Usage

### Analyse a single configuration

```bash
python -m fedtrust analyse path/to/config.json
```

### Analyse a configuration and write JSON output

```bash
python -m fedtrust analyse path/to/config.json -o result.json
```

### List all detection rules

```bash
python -m fedtrust list-rules
```

### Run the full evaluation harness

```bash
python -m fedtrust evaluate test_data/ ground_truth/labels.json -o results/evaluation.json
```

### Launch the desktop GUI

```bash
python -m fedtrust gui
```

The GUI is a presentation layer over the same engine, registry, and
evaluation harness used by the CLI. It provides four tabs: Analyse
Configuration, Run Evaluation, Rule Library, and Live Editor. Launch it
from the project root so the bundled `test_data/` and
`ground_truth/labels.json` can be located automatically.

## Architecture

The tool follows a deterministic rule-based design:

```
src/fedtrust/
├── __init__.py        Package metadata
├── __main__.py        CLI entry point
├── models.py          Data classes (Configuration, Finding, AnalysisResult)
├── registry.py        Rule registry and registration decorator
├── engine.py          Analysis engine that runs rules against configurations
├── evaluation.py      Evaluation harness with precision/recall/F1 computation
├── gui.py             Tkinter desktop interface over the engine and harness
└── rules/
    ├── __init__.py    Imports trigger rule registration
    ├── gcp_rules.py   GCP Workload Identity rules (10 rules)
    └── aws_rules.py   AWS IAM trust policy rules (9 rules)
```

Each detection rule is a pure Python function decorated with `@registry.register`.
This makes rules:

- **Deterministic**: pure functions of the input configuration, no external state
- **Independent**: the failure of one rule does not affect others
- **Provenanced**: every rule cites the source guidance or research that motivates it

## Detection Rules

The tool implements 19 detection rules organised into the five framework
dimensions. See `python -m fedtrust list-rules` for the full list.

| Dimension | Rules |
|-----------|-------|
| Claim Integrity | CI-01, CI-02, CI-03, CI-04 |
| Privilege Alignment | PA-01, PA-02, PA-03, PA-04, PA-05 |
| Session Lifecycle | SL-01, SL-02, SL-03 |
| Token Replay | TR-01 |
| Misconfiguration Surface | MS-01, MS-02, MS-03, MS-04, MS-05, MS-06 |

## Evaluation Dataset

The bundled evaluation dataset (`test_data/`) contains 12 federation
configurations:

- 4 misconfigured GCP Workload Identity Federation configurations
- 4 misconfigured AWS IAM trust policies
- 2 hardened GCP configurations (negative controls)
- 2 hardened AWS configurations (negative controls)

Ground-truth labels are recorded in `ground_truth/labels.json`. Each label
specifies whether the configuration is misconfigured and the specific rule
IDs that should fire against it.

## Reproducing the Dissertation Results

```bash
PYTHONPATH=src python -m fedtrust evaluate test_data ground_truth/labels.json -o results/evaluation.json
```

This produces a complete evaluation report with confusion matrix,
precision, recall, F1 score, and per-configuration breakdown.

## Running the Tests

```bash
python -m unittest discover tests
```

## License

MIT License. Provided as the artefact accompanying the MSc dissertation.

## Citation

If you use FedTrust in research, please cite the accompanying dissertation:

> Ahlawat, A. (2026). *Trust Gaps in Multi-Cloud Identity Federation*.
> MSc Dissertation, Atlantic Technological University, Donegal.
