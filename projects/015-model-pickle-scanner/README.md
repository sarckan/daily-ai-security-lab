# 015 · Model Pickle Scanner

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI Security · **Language:** Python 3.11+ (standard library only)

Checks pickled ML model files (`.pkl`, `.pickle`, and PyTorch `.pt` / `.pth` zip checkpoints) for code that would run when the model is loaded, **without ever loading it**. Every imported Python callable inside the file is recovered and sorted into dangerous, allowlisted or unknown, with byte offsets, a 0-100 risk score and CI exit codes.

## Why it matters

A pickle is not data, it is a tiny program. `pickle.load()` (and `torch.load()` with `weights_only=False`) will import any function named in the file and call it, so a model downloaded from a hub, a shared drive or a colleague can run `os.system("…")` the moment you open it. Model files are now a real supply-chain path into ML pipelines and notebooks. Safer formats like safetensors exist, but plenty of `.pkl` and `.pt` files are still passed around, and you want to know what is inside before you load one.

## How it works

1. **Disassemble, never execute.** `pickletools.genops` walks the opcode stream. Several pickles in one file (legacy torch format) are all scanned; zip checkpoints are opened with `zipfile` and every `*.pkl` member is scanned.
2. **Emulate the stack.** Using each opcode's declared stack effect, the scanner tracks just enough state (strings, `MARK`s, the memo used by `MEMOIZE` / `BINPUT` / `BINGET`) to recover the `module.name` behind `GLOBAL`, `INST` and protocol-4 `STACK_GLOBAL`, even when the names are pulled back out of the memo. It also counts calls (`REDUCE`, `NEWOBJ`, `OBJ`, `INST`, `BUILD`).
3. **Classify each import:**

   | Severity | Points | Rule |
   |---|---|---|
   | `CRITICAL` | 70 | module in a denylist of 20 (`os`, `posix`, `nt`, `subprocess`, `socket`, `shutil`, `runpy`, `importlib`, `ctypes`, `pickle`, `marshal`, …) or a dangerous name (`builtins.eval` / `exec` / `compile` / `__import__` / `getattr` / `open`, `operator.attrgetter` / `methodcaller`) |
   | (none) | 0 | allowlisted model types: `collections.OrderedDict`, `torch._utils._rebuild_tensor_v2`, `torch.*Storage`, `numpy` array reconstruction, plain builtins like `set` / `dict` |
   | `WARNING` | 15 | anything else (unknown import), non-constant `STACK_GLOBAL`, or unparseable data |

4. **Verdict:** `DANGEROUS` if any CRITICAL, `SUSPICIOUS` if only warnings, else `SAFE`. Score = sum of points, capped at 100.

Exit codes: `0` nothing dangerous, `1` a DANGEROUS file (or SUSPICIOUS too with `--strict`), `2` file not found.

## How to run

```bash
cd projects/015-model-pickle-scanner
python pickle_scanner.py --demo
python pickle_scanner.py path/to/model.pt
python pickle_scanner.py models/ --strict --json
python -m pytest -q
```

`--demo` assembles three sample models opcode by opcode in a temp folder (a clean state dict, one with an `os.system` payload, and a `.pt` zip importing an unknown plugin class) and scans them. Nothing is ever unpickled.

## Example output

`python pickle_scanner.py --demo`

```
models/clean_weights.pkl  SAFE  risk 0/100  (1 imports, 1 calls)
models/backdoored_model.pkl  DANGEROUS  risk 70/100  (1 imports, 1 calls)
  CRITICAL byte 46    imports os.system (runs shell commands / touches files)
models/finetuned.pt  SUSPICIOUS  risk 15/100  (1 imports, 1 calls)
  WARNING  finetuned/data.pkl@12 imports plugins.custom.Loader (not on the model allowlist)
3 files: 1 SAFE, 1 SUSPICIOUS, 1 DANGEROUS
```

## Limitations & ideas

- Static allow/denylist: a callable that is not on the denylist but can still be chained into code execution shows up only as a WARNING. Treat SUSPICIOUS as "review before loading" and use `--strict` in CI.
- The stack emulation is approximate by design; it is built to recover import names, not to rebuild objects.
- Only pickle-based formats. safetensors, ONNX and GGUF do not execute code on load and are not scanned. Keras `.h5` Lambda layers and joblib-specific framing are not covered.
- Ideas: per-project allowlist file, a Hugging Face cache walker, a pre-commit hook that blocks new `.pkl` files, and suggesting a safetensors conversion when a file is SAFE.
