# 021 · Import Cycle Detector

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Python Tooling · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Points at a Python package directory and finds its circular imports **without importing or running a single line of it**. Every `.py` file is parsed with `ast`, absolute and relative imports (`from . import x`, `from ..a import b`) are resolved to modules inside the package, and Tarjan's algorithm finds the strongly connected components of the import graph. Each cycle is printed as a shortest concrete path with the `file:line` of every edge. Imports inside a function or an `if TYPE_CHECKING:` block are told apart as *deferred*, because they cannot break at import time; only hard (top-level) cycles fail the run.

## Why it matters

Circular imports are the classic "works on my machine" bug in Python. Everything is fine until someone imports the modules in a different order, adds a new entry point or moves a class, and then:

```text
ImportError: cannot import name 'Product' from partially initialized module 'shop.models' (most likely due to a circular import)
```

The traceback shows where the import failed, not which chain of files caused it, and in a large package that chain can run through five modules. A static check finds every cycle before it ships, in CI, without needing the package's dependencies installed or executing code you do not trust. It also shows which cycles are already defused by a local or `TYPE_CHECKING` import, so you can see where the coupling is and where the real risk is.

## How it works

1. **Parse, never import.** Every `.py` file under the directory (skipping `__pycache__`) is read with `ast.parse`. The module name comes from the path; `__init__.py` names its package. A file with a syntax error is reported and skipped.
2. **Classify each import statement by context.**

   | Context | Kind | Why |
   |---|---|---|
   | module body, `class` body, `try` / `if` / `with` at module level | top level | runs while the module is being imported |
   | inside `def` / `async def` (incl. methods) | `function` (deferred) | runs only when the function is called |
   | inside `if TYPE_CHECKING:` / `if typing.TYPE_CHECKING:` | `TYPE_CHECKING` (deferred) | never runs; only type checkers see it |

3. **Resolve to package modules.** Relative imports climb `level - 1` packages from the current package (a module's parent, or the package itself for `__init__.py`). `from X import name` points at `X.name` when that is a submodule, otherwise at `X`. `import a.b.c` points at the deepest prefix that is a module of the package. Standard-library and third-party imports are ignored. When a pair of modules is linked both ways, the top-level edge wins.
4. **Tarjan SCC.** Strongly connected components with two or more modules are computed on the graph of top-level edges (hard cycles), then on the graph of all edges. A component of the full graph that is not a hard component is a deferred cycle.
5. **Shortest concrete cycle.** For each component, a BFS from the end of every edge back to its start gives the shortest cycle inside the component (for deferred components, the cycle must use a deferred edge). Each edge is printed with the file and line of its import.
6. **Stats and verdict.** Module and edge counts, the module with the highest fan-out (imports most package modules) and fan-in (imported by most). Verdict `FAIL` if any hard cycle exists, else `PASS`.

Exit codes: `0` no hard cycles, `1` hard cycle found, `2` path is not a directory. `--json` prints modules, every edge, every cycle and the stats; `--dot` prints the graph as Graphviz DOT with hard-cycle edges in red and deferred edges dashed (`python import_cycles.py examples/shop --dot | dot -Tsvg > graph.svg`).

## How to run

```bash
cd projects/021-import-cycle-detector
python import_cycles.py examples/shop
python import_cycles.py examples/shop --json
python import_cycles.py examples/shop --dot
python -m pytest -q
```

`examples/shop/` is a tiny synthetic package: `models -> pricing -> discounts -> models` is a hard cycle (`python -c "import shop.models"` from `examples/` really raises the `ImportError` above), `orders <-> notify` is closed only by an import inside a function, and `config`, `cli` and `util/money` are clean.

## Example output

`python import_cycles.py examples/shop`:

```text
Scanned package shop: 10 modules, 13 import edges (2 deferred)
HARD CYCLE 1 (3 modules): breaks at import time
  shop.discounts -> shop.models     discounts.py:2
  shop.models    -> shop.pricing    models.py:4
  shop.pricing   -> shop.discounts  pricing.py:2
DEFERRED CYCLE 1 (2 modules): safe at import, still coupled
  shop.notify -> shop.orders  notify.py:13  [function]
  shop.orders -> shop.notify  orders.py:6
Max fan-out: shop.cli (3)  max fan-in: shop.models (4)
Verdict: FAIL  (1 hard cycle, 1 deferred cycle)
```

## Limitations & ideas

- Static only: `importlib.import_module("shop." + name)`, `__import__` and imports built from strings are invisible.
- `import a.b.c` also executes `a/__init__.py` and `a/b/__init__.py`; only the deepest module gets an edge, which keeps the graph readable but can hide a cycle that runs through a package `__init__`.
- A top-level cycle does not always crash: `import x` (not `from x import name`) between two modules often survives because only the module object is bound. The tool reports it anyway, since a later refactor to `from x import name` turns it into an `ImportError`.
- One shortest cycle is printed per component; a large component can contain many more cycles.
- Ideas: a baseline file so CI fails only on *new* cycles, a "suggest the edge to cut" mode (minimum feedback arc set), layer rules (`models` must not import `api`), and SARIF output.
