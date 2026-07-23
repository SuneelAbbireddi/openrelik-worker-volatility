# Copyright 2024 Google LLC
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
import base64
import json

import pytest

from src import tasks


def test_selected_plugins_dedupes_and_orders():
    config = {
        "plugins": ["windows.pslist.PsList", "windows.pstree.PsTree"],
        "triage": ["windows"],
    }
    result = tasks._selected_plugins(config)
    # First occurrences preserved, no duplicates (pslist is in both the explicit
    # list and the windows triage set).
    assert result[0] == "windows.pslist.PsList"
    assert result.count("windows.pslist.PsList") == 1
    # Triage members present.
    assert "windows.netscan.NetScan" in result


def test_selected_plugins_multi_os_triage():
    result = tasks._selected_plugins({"triage": ["windows", "linux"]})
    assert "windows.pslist.PsList" in result
    assert "linux.bash.Bash" in result


def test_selected_plugins_empty():
    assert tasks._selected_plugins({}) == []


def test_jsonl_row_count():
    stdout = '{"a": 1}\n\n{"a": 2}\n'
    assert tasks._jsonl_row_count(stdout) == 2


def test_no_plugins_raises():
    with pytest.raises(RuntimeError):
        tasks.volatility(
            input_files=[{"path": "/x", "display_name": "mem.raw"}],
            output_path="/tmp",
            workflow_id="wf1",
            task_config={},
        )


def test_volatility_runs_plugin(tmp_path, mocker):
    mem = {"path": str(tmp_path / "mem.raw"), "display_name": "mem.raw", "id": 1}

    mocker.patch.object(
        tasks,
        "_run_plugin",
        return_value=(True, '{"PID": 4, "Name": "System"}\n', ""),
    )

    encoded = tasks.volatility(
        input_files=[mem],
        output_path=str(tmp_path),
        workflow_id="wf1",
        task_config={"plugins": ["windows.pslist.PsList"]},
    )
    result = json.loads(base64.b64decode(encoded).decode("utf-8"))

    assert len(result["output_files"]) == 1
    out = result["output_files"][0]
    assert out["data_type"] == "volatility3:windows.pslist.PsList"
    assert out["extension"] == ".jsonl"
    assert result["task_report"] is not None
