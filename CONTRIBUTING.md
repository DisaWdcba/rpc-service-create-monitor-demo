# Contributing

Thanks for improving this project.

## Development Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
python -m pip install -e . -r requirements-dev.txt
```

## Checks

```powershell
python -m compileall src tests
python -m unittest discover -s tests
pytest
```

## Telemetry Claims

Be precise about attribution confidence. Do not promote nearby SCMR activity to
exact service creation attribution unless the evidence proves it.
