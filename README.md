# OpenRelik worker: Volatility 3

[![Python test](https://github.com/SuneelAbbireddi/openrelik-worker-volatility/actions/workflows/python-test.yaml/badge.svg)](https://github.com/SuneelAbbireddi/openrelik-worker-volatility/actions/workflows/python-test.yaml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

A memory-dump analysis worker for [OpenRelik](https://openrelik.org), powered by
[Volatility 3](https://github.com/volatilityfoundation/volatility3). It runs
Volatility plugins against uploaded memory images and produces **standard,
machine-parseable output** that other OpenRelik workers can consume.

Volatility 3 auto-detects the image OS from its symbol tables, so a single
worker handles **Windows, Linux and macOS** — you just choose which
OS-namespaced plugins to run (`windows.*`, `linux.*`, `mac.*`). It runs natively
on both `amd64` and `arm64` (Apple Silicon) hosts.

---

## Output — designed to chain into the OpenRelik pipeline

| Output | Data type | What it's for |
|---|---|---|
| Per-plugin **JSON Lines** (`.jsonl`) | `volatility3:<plugin>` | The OpenRelik-standard structured format. Downstream workers (LLM, grep, …) pick it up via `data_types` / `filenames` filters. |
| **Timeline body file** (`.body`, optional) | `volatility3:timeline:bodyfile` | A TSK/mactime body file from `timeliner.Timeliner`. Feed it to the **Plaso** worker (bodyfile parser) to build a super-timeline and push to **Timesketch**. |
| **CSV** (`.csv`, optional) | `volatility3:<plugin>:csv` | Spreadsheet-friendly rendering alongside the JSONL. |
| **Task report** (Markdown) | — | Per-plugin status + row-count table, shown in the OpenRelik UI. |

---

## Configuration (UI form)

| Field | Type | Description |
|---|---|---|
| **Plugins** | autocomplete | Pick any installed Volatility plugin. The list is **discovered from the installed Volatility version** at startup, so it's always valid and complete (~200 plugins). |
| **Quick triage preset** | autocomplete (multi) | Add a curated set of common plugins for `windows`, `linux`, and/or `mac` in one click. Combines with anything picked above. |
| **Generate timeline body file** | checkbox | Also run `timeliner.Timeliner --create-bodyfile` for the Plaso/Timesketch bridge. |
| **Also emit CSV** | checkbox | Write CSV in addition to JSONL. |

At least one plugin (or the timeline option) must be selected.

**Triage presets** (invalid names for the installed Volatility version are
skipped automatically):

- **windows**: `info, pslist, pstree, psscan, cmdline, dlllist, netscan, netstat, malfind, svcscan, registry.hivelist`
- **linux**: `pslist, pstree, psscan, bash, lsof, sockstat, malfind, check_syscall, check_modules, kmsg`
- **mac**: `pslist, pstree, psaux, lsof, netstat, malfind, bash`

---

## Symbol tables (important)

Volatility needs a symbol table matching the **exact kernel build** of the image:

- **Windows** — symbols are downloaded automatically from Microsoft's symbol
  server on first use (needs outbound network), and many common builds ship
  bundled with Volatility. No action required.
- **Linux / macOS** — there is no public symbol server. You must build an ISF
  symbol table from the *exact* target kernel with
  [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) and place it
  in Volatility's `symbols/` path. To make it available to the worker, mount it
  into the container, e.g. add to the service:
  ```yaml
      volumes:
        - ./data:/usr/share/openrelik/data:z
        - ./symbols:/openrelik/.venv/lib/python3.12/site-packages/volatility3/symbols/linux
  ```

Plugins that can't find matching symbols are reported as `failed` in the task
report; the rest of the run continues. Likewise, plugins that don't support the
image's OS version (e.g. `windows.netscan` on Windows XP) are reported as
`failed` and skipped — this is expected, not an error.

---

## Install / Deploy

The worker is a standard OpenRelik worker container wired into your OpenRelik
`docker-compose.yml`. Pick **one** of the two options below.

### Option A — use the prebuilt image (recommended)

Add this service to your OpenRelik `docker-compose.yml`:

```yaml
  openrelik-worker-volatility:
    container_name: openrelik-worker-volatility
    image: ghcr.io/SuneelAbbireddi/openrelik-worker-volatility:latest
    restart: always
    environment:
      - REDIS_URL=redis://openrelik-redis:6379
    volumes:
      # Indicate shared mount for SELinux; :z is ignored on platforms without SELinux.
      - ./data:/usr/share/openrelik/data:z
    command: "celery --app=src.app worker --task-events --concurrency=2 --loglevel=INFO -Q openrelik-worker-volatility"
```

Then start it:

```bash
docker compose up -d openrelik-worker-volatility
```

### Option B — build from source

```bash
git clone https://github.com/SuneelAbbireddi/openrelik-worker-volatility.git
```

Reference it with a `build:` context in your `docker-compose.yml`:

```yaml
  openrelik-worker-volatility:
    container_name: openrelik-worker-volatility
    build: ./openrelik-worker-volatility
    image: openrelik-worker-volatility:local
    restart: always
    environment:
      - REDIS_URL=redis://openrelik-redis:6379
    volumes:
      - ./data:/usr/share/openrelik/data:z
    command: "celery --app=src.app worker --task-events --concurrency=2 --loglevel=INFO -Q openrelik-worker-volatility"
```

```bash
docker compose up -d --build openrelik-worker-volatility
```

### Verify it registered

```bash
# The worker should connect to Redis and register its queue/task:
docker compose logs openrelik-worker-volatility | grep -E "ready|openrelik-worker-volatility.tasks"
```

In the OpenRelik UI, create/open an investigation, upload a memory image, add a
**Volatility 3** task to a workflow, choose a triage preset (or specific
plugins), and run.

---

## Usage example

1. Upload a Windows memory image (e.g. a `.raw` / `.mem` / `.vmem`).
2. Add the **Volatility 3** task.
3. Set **Quick triage preset → windows**, tick **Generate timeline body file**.
4. Run. You'll get one `.jsonl` per plugin, plus a `.body` timeline file.
5. (Optional) Add a downstream **Plaso** task consuming the body file, then a
   **Timesketch** task, to land a super-timeline in Timesketch.

---

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install "celery[redis]" openrelik-worker-common pytest pytest-mock pytest-cov
pytest -s --cov=src
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Credits

- Built on the [OpenRelik worker template](https://github.com/openrelik/openrelik-worker-template)
  and [openrelik-worker-common](https://github.com/openrelik/openrelik-worker-common).
- Analysis powered by [Volatility 3](https://github.com/volatilityfoundation/volatility3)
  by the Volatility Foundation.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
