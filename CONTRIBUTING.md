# Contributing

Contributions are welcome! This worker follows the
[OpenRelik worker](https://openrelik.org/docs/) conventions.

## Development setup

```bash
git clone https://github.com/SuneelAbbireddi/openrelik-worker-volatility.git
cd openrelik-worker-volatility
python -m venv .venv && source .venv/bin/activate
pip install "celery[redis]" openrelik-worker-common pytest pytest-mock pytest-cov
```

## Running tests

```bash
pytest -s --cov=src
```

Please add or update tests for any behaviour change. Keep the task's output
contract stable: per-plugin JSONL tagged `volatility3:<plugin>` and the
timeline body file tagged `volatility3:timeline:bodyfile`.

## Pull requests

1. Fork and create a feature branch.
2. Make your change with tests and a clear description.
3. Ensure `pytest` and the Docker build pass.
4. Open a PR against `main`.

## Reporting bugs

Open a GitHub issue with the Volatility version, the OS of the memory image,
the plugins selected, and the relevant portion of the task log.
