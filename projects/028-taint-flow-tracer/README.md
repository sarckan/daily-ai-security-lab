# 028 · Taint Flow Tracer

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Python Tooling · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Finds places in Python code where untrusted input reaches a dangerous call without passing through a sanitiser, and prints the full path the data took, e.g. `input() L12 -> host L12 -> cmd L13 -> os.system L14`. The code is parsed with `ast`; it is never imported or executed.

## Why it matters

Most injection bugs are not one bad line. A value arrives from `input()`, `sys.argv`, an environment variable or `request.args`, gets concatenated into a string two lines later and ends up in `os.system`, `cursor.execute` or `eval` somewhere else. A grep for `os.system` finds every call, safe or not, and a reviewer still has to trace each variable back by hand. Taint analysis does that tracing automatically, so you only look at the calls that actually receive attacker-controlled data, and you see why.

## How it works

1. **Parse** each file with `ast` and resolve imports, so `from os import system as run` and `import subprocess as sp` are still recognised.
2. **Sources** mark values as tainted: `input()`, `sys.argv`, `sys.stdin`, `os.environ` / `os.getenv`, any `request.*` attribute (Flask-style handlers) and, with `--taint-params`, every function parameter.
3. **Propagate** statement by statement through each function: assignments, f-strings, `+` / `%` / `.format`, method calls on tainted values, tuple unpacking, `+=`, `for` loops and `with ... as`. `if`/`else` branches are analysed separately and merged (tainted if either side is); loops are run twice so taint carried around the loop is seen. Re-assigning a clean value clears the taint.
4. **Sanitisers** stop taint: `int`, `float`, `bool`, `len`, `shlex.quote`, `html.escape`, `re.escape`, `os.path.basename`, `urllib.parse.quote`, `secure_filename`.
5. **Sinks** are checked against the taint of their first argument:

   | Rule | Severity | Sink |
   |---|---|---|
   | TF001 | CRITICAL | code injection: `eval`, `exec`, `compile` |
   | TF002 | CRITICAL | command injection: `os.system`, `os.popen`, `subprocess.getoutput`, `subprocess.run/call/Popen/check_*` with `shell=True` |
   | TF003 | HIGH | SQL injection: `.execute`, `.executemany`, `.executescript` with a tainted query string (bound parameters are fine) |
   | TF004 | MEDIUM | path traversal: `open`, `os.remove`, `os.unlink`, `shutil.rmtree`, `send_file` |
   | TF005 | HIGH | unsafe deserialisation: `pickle.load(s)`, `marshal.loads`, `yaml.load` without a Safe loader |

6. **Score.** CRITICAL 40, HIGH 25, MEDIUM 10, capped at 100. Exit code 1 if any finding is at or above `--fail-on` (default `medium`), 0 otherwise, 2 for unreadable or unparsable files.

## How to run

```bash
cd projects/028-taint-flow-tracer
python taint_tracer.py examples/vulnerable_app.py
python taint_tracer.py path/to/your/code --taint-params --json
python -m pytest -q
```

## Example output

`python taint_tracer.py examples/vulnerable_app.py`:

```text
Taint flow trace: 1 file(s), 8 functions, 8 sink calls checked

CRITICAL TF002 command-injection      vulnerable_app.py:14 in ping_host()
    os.system(cmd)
    flow: input() L12 -> host L12 -> cmd L13 -> os.system L14
CRITICAL TF002 command-injection      vulnerable_app.py:30 in archive()
    subprocess.run(f"tar czf backup.tgz {folder}", shell=True)
    flow: os.environ L29 -> folder L29 -> subprocess.run L30
CRITICAL TF001 code-injection         vulnerable_app.py:40 in calculator()
    return eval(expr)
    flow: input() L39 -> expr L39 -> eval L40
HIGH     TF003 sql-injection          vulnerable_app.py:20 in find_user()
    return conn.execute(query).fetchall()
    flow: sys.argv L18 -> name L18 -> query L19 -> .execute L20
HIGH     TF005 unsafe-deserialization vulnerable_app.py:45 in load_session()
    return pickle.loads(blob)
    flow: sys.stdin L44 -> blob L44 -> pickle.loads L45

Tainted sinks: 5   Clean sinks: 3
Risk score: 100/100
```

The three clean sinks are the deliberate safe twins in the example: `find_user_safe` binds the name as an SQL parameter, `archive_safe` wraps the value in `shlex.quote`, and `read_report` converts the page number with `int()` before it reaches `open`.

## Limitations & ideas

- Intra-procedural only: taint does not follow values into other functions or back out through `return`. `--taint-params` is the conservative switch for handler-style code.
- Unknown calls propagate taint (`foo(x)` is tainted if `x` is), which favours false positives over misses; custom sanitisers are not recognised yet.
- Only the first argument of a sink is checked, and containers and object attributes are tracked per variable, not per field.
- Ideas: a config file for project-specific sources, sinks and sanitisers; inter-procedural summaries; SARIF output for code-scanning in CI.
