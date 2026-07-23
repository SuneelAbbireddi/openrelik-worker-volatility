# Copyright 2026 Suneel Abbireddi
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""OpenRelik worker: Volatility 3 memory dump analysis.

Runs one or more Volatility 3 plugins against uploaded memory images and emits
standard, machine-parseable output that downstream OpenRelik workers can consume:

* Per-plugin JSON Lines (``.jsonl``) files, tagged with the data type
  ``volatility3:<plugin>`` (e.g. ``volatility3:windows.pslist.PsList``). JSONL is
  the OpenRelik-standard structured format and can be picked up by the LLM,
  grep and other analysis workers via ``data_types`` / ``filenames`` filters.
* An optional TSK/mactime **body file** produced by ``timeliner.Timeliner``,
  tagged ``volatility3:timeline:bodyfile``. This is the standard timeline
  interchange format: feed it to the Plaso worker (bodyfile parser) to build a
  super-timeline and push it to Timesketch.

Volatility 3 auto-detects the OS from the image via its symbol tables, so a
single worker handles Windows, Linux and macOS. The user simply selects which
OS-namespaced plugins to run (``windows.*`` / ``linux.*`` / ``mac.*``).
"""

import os
import shutil
import subprocess
import tempfile
from celery.utils.log import get_task_logger

from openrelik_worker_common.file_utils import create_output_file
from openrelik_worker_common.reporting import MarkdownTable, Report
from openrelik_worker_common.task_utils import create_task_result, get_input_files

from .app import celery

logger = get_task_logger(__name__)

# Task name used to register and route the task to the correct queue.
TASK_NAME = "openrelik-worker-volatility.tasks.volatility"

# Volatility 3 console entry point.
VOL_BINARY = "vol"


def _discover_plugins() -> list[str]:
    """Return the full list of available Volatility 3 plugin identifiers.

    Mirrors what the Volatility CLI does internally so the picker always offers
    valid, version-accurate plugin names (e.g. ``windows.pslist.PsList``). Falls
    back to a small curated list if discovery fails (e.g. during unit tests where
    the framework is not importable).
    """
    try:
        import volatility3.plugins
        from volatility3 import framework

        framework.import_files(volatility3.plugins, ignore_errors=True)
        return sorted(framework.list_plugins().keys())
    except Exception as error:  # pragma: no cover - defensive fallback
        logger.warning("Volatility plugin discovery failed: %s", error)
        return sorted(
            set(WINDOWS_TRIAGE + LINUX_TRIAGE + MAC_TRIAGE + [TIMELINER_PLUGIN])
        )


# Curated "triage" plugin sets, exposed as one-click checkboxes. Any name not
# present in the installed Volatility version is silently dropped at runtime, so
# these stay robust across Volatility upgrades.
WINDOWS_TRIAGE = [
    "windows.info.Info",
    "windows.pslist.PsList",
    "windows.pstree.PsTree",
    "windows.psscan.PsScan",
    "windows.cmdline.CmdLine",
    "windows.dlllist.DllList",
    "windows.netscan.NetScan",
    "windows.netstat.NetStat",
    "windows.malfind.Malfind",
    "windows.svcscan.SvcScan",
    "windows.registry.hivelist.HiveList",
]

LINUX_TRIAGE = [
    "linux.pslist.PsList",
    "linux.pstree.PsTree",
    "linux.psscan.PsScan",
    "linux.bash.Bash",
    "linux.lsof.Lsof",
    "linux.sockstat.Sockstat",
    "linux.malfind.Malfind",
    "linux.check_syscall.Check_syscall",
    "linux.check_modules.Check_modules",
    "linux.kmsg.Kmsg",
]

MAC_TRIAGE = [
    "mac.pslist.PsList",
    "mac.pstree.PsTree",
    "mac.psaux.Psaux",
    "mac.lsof.Lsof",
    "mac.netstat.Netstat",
    "mac.malfind.Malfind",
    "mac.bash.Bash",
]

TIMELINER_PLUGIN = "timeliner.Timeliner"

# Friendly names for the one-click triage presets shown in the UI.
TRIAGE_SETS = {
    "windows": WINDOWS_TRIAGE,
    "linux": LINUX_TRIAGE,
    "mac": MAC_TRIAGE,
}

# All discoverable plugins for the autocomplete picker.
AVAILABLE_PLUGINS = _discover_plugins()

# Task metadata for registration in the core system. Rendered as the task's
# configuration form in the UI.
TASK_METADATA = {
    "display_name": "Volatility 3",
    "description": (
        "Analyze memory images with Volatility 3. Supports Windows, Linux and "
        "macOS. Emits JSONL per plugin and an optional timeline body file for "
        "the Plaso/Timesketch pipeline."
    ),
    "task_config": [
        {
            "name": "plugins",
            "label": "Plugins",
            "description": (
                "Select one or more Volatility 3 plugins to run. Plugin names are "
                "OS-namespaced (windows.* / linux.* / mac.*). Volatility "
                "auto-detects the image OS."
            ),
            "type": "autocomplete",
            "items": AVAILABLE_PLUGINS,
            "required": False,
        },
        {
            "name": "triage",
            "label": "Quick triage preset",
            "description": (
                "Optionally add a curated set of common plugins for one or more "
                "operating systems, instead of picking each plugin by hand. "
                "Combines with anything selected above."
            ),
            "type": "autocomplete",
            "items": list(TRIAGE_SETS.keys()),
            "required": False,
        },
        {
            "name": "generate_timeline",
            "label": "Generate timeline body file",
            "description": (
                "Run timeliner.Timeliner and produce a TSK/mactime body file "
                "(data type volatility3:timeline:bodyfile) for the "
                "Plaso -> Timesketch pipeline."
            ),
            "type": "checkbox",
            "required": False,
        },
        {
            "name": "also_csv",
            "label": "Also emit CSV",
            "description": "Additionally write a CSV rendering alongside the JSONL output.",
            "type": "checkbox",
            "required": False,
        },
    ],
}


def _selected_plugins(task_config: dict) -> list[str]:
    """Build the ordered, de-duplicated list of plugins to run from the config."""
    selected: list[str] = []

    def _add(names):
        for name in names:
            name = name.strip()
            if name and name not in selected:
                selected.append(name)

    plugins = task_config.get("plugins") or []
    if isinstance(plugins, str):
        plugins = [p for p in plugins.replace(",", "\n").splitlines()]
    _add(plugins)

    triage = task_config.get("triage") or []
    if isinstance(triage, str):
        triage = [triage]
    for preset in triage:
        _add(TRIAGE_SETS.get(str(preset).strip().lower(), []))

    return selected


def _run_plugin(mem_path: str, plugin: str, renderer: str) -> tuple[bool, str, str]:
    """Run a single Volatility plugin.

    Returns:
        (success, stdout, stderr). ``success`` is True on exit code 0.
    """
    command = [VOL_BINARY, "-q", "-r", renderer, "-f", mem_path, plugin]
    logger.info("Running: %s", " ".join(command))
    process = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return process.returncode == 0, process.stdout, process.stderr


def _jsonl_row_count(stdout: str) -> int:
    """Count non-empty JSONL rows in Volatility stdout."""
    return sum(1 for line in stdout.splitlines() if line.strip())


@celery.task(bind=True, name=TASK_NAME, metadata=TASK_METADATA)
def volatility(
    self,
    pipe_result: str = None,
    input_files: list = None,
    output_path: str = None,
    workflow_id: str = None,
    task_config: dict = None,
) -> str:
    """Run selected Volatility 3 plugins against input memory images.

    Args:
        pipe_result: Base64-encoded result from the previous Celery task, if any.
        input_files: List of input file dictionaries (unused if pipe_result exists).
        output_path: Path to the output directory.
        workflow_id: ID of the workflow.
        task_config: User configuration for the task.

    Returns:
        Base64-encoded dictionary containing task results.
    """
    input_files = get_input_files(pipe_result, input_files or [])
    task_config = task_config or {}
    output_files = []

    plugins = _selected_plugins(task_config)
    generate_timeline = bool(task_config.get("generate_timeline"))
    also_csv = bool(task_config.get("also_csv"))

    if not plugins and not generate_timeline:
        raise RuntimeError(
            "No plugins selected. Choose plugins, enable a triage set, or enable "
            "'Generate timeline body file'."
        )

    if not input_files:
        raise RuntimeError("No input files provided to the Volatility worker.")

    report = Report("Volatility 3 Analysis")
    base_command = f"{VOL_BINARY} -q -r jsonl -f <memory_image> <plugin>"

    for input_file in input_files:
        mem_path = input_file.get("path")
        mem_name = input_file.get("display_name") or "memory_image"

        section = report.add_section()
        section.add_header(f"Image: {mem_name}", level=2)
        results_table = MarkdownTable(["Plugin", "Status", "Rows"])

        for plugin in plugins:
            success, stdout, stderr = _run_plugin(mem_path, plugin, "jsonl")

            if not success and not stdout.strip():
                # Plugin produced nothing usable (wrong OS, missing symbols, etc.).
                logger.error("Plugin %s failed: %s", plugin, stderr.strip())
                results_table.add_row([plugin, "failed", "0"])
                continue

            output_file = create_output_file(
                output_path,
                display_name=f"{mem_name}.{plugin}",
                extension="jsonl",
                data_type=f"volatility3:{plugin}",
                source_file_id=input_file.get("id"),
            )
            with open(output_file.path, "w") as fh:
                fh.write(stdout)
            output_files.append(output_file.to_dict())

            row_count = _jsonl_row_count(stdout)
            results_table.add_row(
                [plugin, "ok" if success else "partial", str(row_count)]
            )

            if also_csv:
                csv_ok, csv_out, _ = _run_plugin(mem_path, plugin, "csv")
                if csv_out.strip():
                    csv_file = create_output_file(
                        output_path,
                        display_name=f"{mem_name}.{plugin}",
                        extension="csv",
                        data_type=f"volatility3:{plugin}:csv",
                        source_file_id=input_file.get("id"),
                    )
                    with open(csv_file.path, "w") as fh:
                        fh.write(csv_out)
                    output_files.append(csv_file.to_dict())

        if generate_timeline:
            timeline_file = _run_timeliner(
                mem_path, mem_name, output_path, input_file.get("id")
            )
            if timeline_file:
                output_files.append(timeline_file.to_dict())
                results_table.add_row([TIMELINER_PLUGIN, "ok (body file)", "-"])
            else:
                results_table.add_row([TIMELINER_PLUGIN, "failed", "0"])

        section.add_table(results_table)

    if not output_files:
        raise RuntimeError(
            "Volatility produced no output. The image OS may not match the "
            "selected plugins, or required symbol tables are unavailable."
        )

    return create_task_result(
        output_files=output_files,
        workflow_id=workflow_id,
        command=base_command,
        meta={},
        task_report=report.to_dict(),
    )


def _run_timeliner(mem_path, mem_name, output_path, source_file_id):
    """Run timeliner.Timeliner with a body file and return its OutputFile.

    The plugin writes ``volatility.body`` into the directory passed via ``-o``.
    We run it in an isolated temp dir, then move the body file into the OpenRelik
    output tree as a registered output file.
    """
    with tempfile.TemporaryDirectory(dir=output_path) as tmpdir:
        command = [
            VOL_BINARY,
            "-q",
            "-r",
            "none",
            "-o",
            tmpdir,
            "-f",
            mem_path,
            TIMELINER_PLUGIN,
            "--create-bodyfile",
        ]
        logger.info("Running: %s", " ".join(command))
        process = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        body_src = os.path.join(tmpdir, "volatility.body")
        if not os.path.exists(body_src):
            logger.error("Timeliner produced no body file: %s", process.stderr.strip())
            return None

        output_file = create_output_file(
            output_path,
            display_name=f"{mem_name}.timeliner",
            extension="body",
            data_type="volatility3:timeline:bodyfile",
            source_file_id=source_file_id,
        )
        shutil.move(body_src, output_file.path)
        return output_file
