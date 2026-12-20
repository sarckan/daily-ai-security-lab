import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from taint_tracer import analyze_paths, analyze_source, main  # noqa: E402


def rules(src: str, **kw) -> list[str]:
    return [f.rule for f in analyze_source(src, **kw).findings]


def test_example_app_findings():
    report = analyze_paths([ROOT / "examples" / "vulnerable_app.py"])
    assert sorted(f.rule for f in report.findings) == ["TF001", "TF002", "TF002", "TF003", "TF005"]
    assert report.sinks_checked == 8
    assert report.functions == 8
    assert report.score == 100


def test_flow_is_reported_step_by_step():
    src = "import os\ndef f():\n    host = input()\n    cmd = 'ping ' + host\n    os.system(cmd)\n"
    (finding,) = analyze_source(src).findings
    assert finding.flow == ["input() L3", "host L3", "cmd L4", "os.system L5"]
    assert finding.function == "f"


def test_parameterized_sql_is_clean():
    src = "import sys\ndef f(c):\n    n = sys.argv[1]\n    c.execute('SELECT ?', (n,))\n"
    assert rules(src) == []


def test_fstring_sql_is_flagged():
    src = "import sys\ndef f(c):\n    n = sys.argv[1]\n    c.execute(f'SELECT {n}')\n"
    assert rules(src) == ["TF003"]


def test_sanitizers_stop_taint():
    src = ("import os, shlex\ndef f():\n    x = shlex.quote(input())\n    os.system('ls ' + x)\n"
           "    y = int(input())\n    eval(str(y))\n")
    assert rules(src) == []


def test_reassignment_clears_taint():
    src = "def f():\n    x = input()\n    x = 'safe'\n    eval(x)\n"
    assert rules(src) == []


def test_branch_keeps_taint_from_either_side():
    src = "def f(flag):\n    x = 'a'\n    if flag:\n        x = input()\n    eval(x)\n"
    assert rules(src) == ["TF001"]


def test_subprocess_without_shell_is_not_a_sink():
    src = "import subprocess\ndef f():\n    subprocess.run(['ls', input()])\n"
    report = analyze_source(src)
    assert report.findings == [] and report.sinks_checked == 0


def test_aliases_and_from_imports():
    src = ("from os import system as run\nimport subprocess as sp\nimport sys\n"
           "def f():\n    run(sys.argv[1])\n    sp.call(sys.argv[2], shell=True)\n")
    report = analyze_source(src)
    assert [f.sink for f in report.findings] == ["os.system", "subprocess.call"]


def test_flask_request_is_a_source():
    src = ("from flask import request, send_file\n"
           "def download():\n    name = request.args.get('f')\n    return send_file(name)\n")
    (finding,) = analyze_source(src).findings
    assert finding.rule == "TF004"
    assert finding.flow[0] == "flask.request.args L3"


def test_yaml_safe_loader_is_clean():
    src = "import yaml\ndef f():\n    yaml.load(input(), Loader=yaml.SafeLoader)\n    yaml.load(input())\n"
    assert rules(src) == ["TF005"]


def test_taint_params_flag():
    src = "def handler(path):\n    return open(path).read()\n"
    assert rules(src) == []
    assert rules(src, taint_params=True) == ["TF004"]


def test_loop_and_augassign_propagate():
    src = "import sys\ndef f():\n    cmd = 'echo'\n    for arg in sys.argv:\n        cmd += ' ' + arg\n    eval(cmd)\n"
    assert rules(src) == ["TF001"]


def test_cli_exit_codes_and_json(capsys, tmp_path):
    clean = tmp_path / "clean.py"
    clean.write_text("print('hi')\n")
    assert main([str(clean)]) == 0
    assert main([str(ROOT / "examples")]) == 1
    capsys.readouterr()
    assert main([str(ROOT / "examples"), "--json", "--fail-on", "critical"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["score"] == 100 and len(data["findings"]) == 5
    bad = tmp_path / "bad.py"
    bad.write_text("def (:\n")
    assert main([str(bad)]) == 2
