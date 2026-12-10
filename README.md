# ModelHawk

[![CI](https://github.com/Pyhroff/ModelHawk/actions/workflows/ci.yml/badge.svg)](https://github.com/Pyhroff/ModelHawk/actions/workflows/ci.yml)

A static scanner for serialized ML model files. It finds code-execution payloads in PyTorch and pickle files by reading their opcodes, without loading them.

---

## Background

PyTorch saves models with Python's `pickle`, and loading a pickle (`torch.load()` / `pickle.load()`) can run code stored in the file. Loading a pretrained model from a public hub can therefore mean running someone else's code. Malicious models have been found on public hubs, and tools such as [`picklescan`](https://github.com/mmaitre314/picklescan), Protect AI's [`modelscan`](https://github.com/protectai/modelscan) and Trail of Bits' [`fickling`](https://github.com/trailofbits/fickling) exist to catch them.

ModelHawk is a small, dependency-free scanner for the same problem. The repository has three parts:

- **The scanner** (`modelhawk.py`) disassembles the pickle opcode stream and flags the imports and calls that make loading run code.
- **A sample generator** (`make_samples.py`) builds harmless malicious models, so you can see the scanner catch a payload you wrote yourself.
- **Tests** check detection on both pickle protocols and check that scanning never runs a payload.

Standard library only: no `torch`, no `numpy`, no network access.

---

## How the attack works

Pickle is a tiny stack VM. During a load it can import any global and call it. The classic delivery is the `__reduce__` hook — whatever `(callable, args)` tuple it returns gets **executed** on load:

```python
class Payload:
    def __reduce__(self):
        import os
        return (os.system, ("whoami",))     # runs the instant someone load()s this
```

Pickle that object into a `.pkl` (or drop it inside a `.pt` zip as `data.pkl`) and ship it. The victim doesn't run anything "suspicious" — they just **load a model**.

> Building the file is safe: `pickle.dumps` only *records* the `(callable, args)` tuple — it never invokes the callable. Execution happens only on **load**. ModelHawk relies on this: it reads the recorded opcodes and never loads the file.

---

## Detection coverage

ModelHawk currently checks three serialization/configuration surfaces without deserializing the input:

| Surface | Formats | Detection approach | Current status |
|---|---|---|---|
| Pickle code execution | `.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`, `.bin`, `.joblib`, `.dill`, `.model` | Static opcode analysis with `pickletools`; dangerous globals and invocation opcodes are classified by severity | Implemented |
| Unsafe PyYAML tags | `.yaml`, `.yml` | Byte-level detection of `!!python/*` tags commonly associated with unsafe loaders | Implemented |
| NumPy object arrays | `.npy`, object arrays inside `.npz` | Parses the NumPy header and statically inspects the embedded pickle when the dtype is object | Implemented |
| Safe tensor containers | `.safetensors` | Recognizes the non-pickle container and reports no pickle execution path | Implemented |

This is **static detection, not proof of safety**. A SAFE result means the scanner did not identify a supported dangerous pattern; it does not establish that arbitrary downstream parsers, custom loaders, native extensions, or application code are safe.

## What ModelHawk looks at

It walks the opcode stream with the stdlib **`pickletools`** (a pure parser — no deserialization) and flags:

| Opcode | Meaning | Why it matters |
|---|---|---|
| `GLOBAL` (proto ≤3) | import `module.name` (inline) | how `os.system` / `builtins.exec` get referenced |
| `STACK_GLOBAL` (proto ≥4) | import `module.name` (from stack) | same, but module+name arrive as two preceding strings |
| `REDUCE` | call `callable(*args)` | **the trigger** that actually executes the import |
| `INST` / `OBJ` / `NEWOBJ` / `BUILD` | build an object / run `__setstate__` | alternate execution / gadget paths |

Each imported global is scored by a **severity table** (full lists in `modelhawk.py`):

- **CRITICAL** — `os` / `nt` / `posix`, `subprocess`, `builtins.exec|eval|compile|__import__`, `ctypes`, `runpy`, `pty`, `code.InteractiveInterpreter`, …
- **HIGH** — `socket`, `shutil`, `importlib`, `marshal`, `urllib`/`requests` (network exfil), nested `_pickle`, …
- **MEDIUM** — `base64`/`zlib`/`codecs` (payload obfuscation), or any *unrecognized* import → "manual review."
- **INFO / SAFE** — expected ML machinery (`collections.OrderedDict`, `torch.*`, `numpy.*` rebuild functions).

> **Custom classes.** Real models often pickle references to their own classes (`GLOBAL mymodel MyNet`). These are reported as MEDIUM (manual review). Because `--fail-on` defaults to `HIGH`, a model with custom classes passes, while imports such as `os`, `subprocess` or `builtins.exec` (CRITICAL) and `socket` or `shutil` (HIGH) fail the build.

### Scan pipeline

```mermaid
flowchart TD
    P["path(s)"] --> GP["gather_paths<br/>(recurse, pick model files)"]
    GP --> SF{"scan_file<br/>by extension / magic"}
    SF -->|".safetensors"| ST["SAFE<br/>(no pickle, no code path)"]
    SF -->|".yaml / .yml"| Y["scan_yaml_bytes<br/>(python/* tags)"]
    SF -->|".npy"| N["scan_npy_bytes<br/>(object arrays embed a pickle)"]
    SF -->|"pickle / zip (.pt, .bin, .npz)"| IT["iter_pickle_streams<br/>(bounded member count and size)"]
    IT --> SP["scan_pickle_bytes<br/>(opcode walk, never unpickles)"]
    SP --> CG["classify_global<br/>(dangerous callables)"]
    Y --> V["verdict per file<br/>(worst stream wins)"]
    N --> V
    CG --> V
    ST --> V
    V --> R["print_reports / --json<br/>(--disasm for opcodes)"]
    R --> X{"--fail-on<br/>threshold"}
    X -->|"met"| E1["exit non-zero"]
    X -->|"not met"| E0["exit 0"]
```

### Two naming details a denylist has to handle

1. **`os.system` is `nt.system`.** On Windows, `pickle.dumps(os.system)` serializes the module as **`nt`** (`posix` on Linux) — the OS backend, not `os`. A denylist that only knows `os` misses every Windows-built payload. ModelHawk covers the whole `os`/`nt`/`posix` family.
2. **`exec` changes name by protocol.** Protocol 2 emits **`__builtin__.exec`** (the Python-2 module name, kept for back-compat); protocol 5 emits **`builtins.exec`**. The demo below shows both — and both are flagged.

---

## Quickstart

```bash
pip install modelhawk        # or run modelhawk.py from a clone: it is a single stdlib-only file

# 1) See the whole story (craft samples -> scan -> disassemble one), from a clone:
python demo.py

# 2) Scan a directory of real models (recurses, picks model extensions):
modelhawk ~/Downloads/models/

# 3) CI gate — non-zero exit if anything is HIGH or worse:
modelhawk model.pt --fail-on HIGH ; echo "exit=$?"

# 4) Machine-readable:
modelhawk model.pt --json
```

Useful flags: `--disasm` (full opcode dump for flagged files), `--json`, `--quiet` (only flagged files), `--fail-on {SAFE..CRITICAL}`, `--no-color`.

---

## Example output

![terminal demo: modelhawk samples --no-color](https://raw.githubusercontent.com/Pyhroff/ModelHawk/main/docs/assets/demo.svg)

_Real output of `modelhawk.py samples --no-color` after `python demo.py` crafted the samples (ANSI stripped; exits 1 because CRITICAL findings exist). Paths show `posix.system` because this run was on Linux._

Scanning the crafted corpus (`python demo.py`):

```
[ OK ] SAFE     samples/benign_state_dict.pkl
[!!!!] CRITICAL samples/malicious_exec.p2.pkl
        |- REDUCE -> __builtin__.exec   (invokes dangerous callable __builtin__.exec())
           opcodes: GLOBALx1  REDUCEx1
[!!!!] CRITICAL samples/malicious_exec.p5.pkl
        |- REDUCE -> builtins.exec   (invokes dangerous callable builtins.exec())
           opcodes: STACK_GLOBALx1  REDUCEx1
[!!!!] CRITICAL samples/malicious_os_system.p2.pkl
        |- REDUCE -> nt.system   (imports nt.system from 'nt' (code / process / file execution))
           opcodes: GLOBALx1  REDUCEx1
[!!!!] CRITICAL samples/malicious_os_system.p5.pkl
        |- REDUCE -> nt.system   (imports nt.system from 'nt' (code / process / file execution))
           opcodes: STACK_GLOBALx1  REDUCEx1
[!!!!] CRITICAL samples/malicious_pytorch_model.pt
        |- REDUCE -> nt.system   (imports nt.system from 'nt' (code / process / file execution))
           opcodes [archive/data.pkl]: GLOBALx1  REDUCEx1
[ OK ] SAFE     samples/safe_model.safetensors
        |- safetensors format - no pickle, no code-execution path

scanned 7 file(s)  ->  CRITICAL:5  SAFE:2
```

The `--disasm` view of one malicious sample:

```
    0: \x80 PROTO      2
    2: c    GLOBAL     'nt system'      <-- import os.system (as nt.system on Windows)
   15: X    BINUNICODE 'echo You just executed code hidden in an ML model. > PWNED.txt'
   84: \x85 TUPLE1                      <-- build the (cmd,) argument tuple
   87: R    REDUCE                      <-- CALL nt.system(cmd)  == code execution on load
   90: .    STOP
```

---

## Safety design

- The scanner **never deserializes** a model. It uses only `pickletools.genops` / `pickletools.dis`, which *parse* opcodes — they never construct objects or invoke `__reduce__`. Inspecting a malicious pickle is safe.
- This is enforced by a test (`test_scanner_contains_no_unpickling_calls`) that walks the scanner's **AST** and fails the build if anyone ever adds an `import pickle`, a `.load()/.loads()`, or an `Unpickler`.
- The bundled "malicious" samples are harmless by construction — their payload only writes a `PWNED.txt` marker; no deletion, persistence, or network. A test scans them from a temp directory and asserts no marker is ever created — i.e. the scanner inspects an exploit **without firing it**.

```
$ python tests/test_modelhawk.py
PASS  test_detection_and_no_false_positives        # both protocols + the .pt zip
PASS  test_scanning_never_detonates_payload        # no PWNED.txt after scanning
PASS  test_scanner_contains_no_unpickling_calls    # AST invariant
PASS  test_classify_global_severity_table          # severity table / false-positive path
PASS  test_yaml_detection
PASS  test_npy_object_array_handcrafted
PASS  test_npy_float_array_safe
PASS  test_npy_header_bounds_and_versions
PASS  test_npy_real_numpy_object_array
PASS  test_zip_member_resource_limits
10/10 passed
```

---

## The fix: `safetensors`

The root cause is that pickle can call arbitrary functions by design. The standard fix is [**safetensors**](https://github.com/huggingface/safetensors): a simple container with an 8-byte length, a JSON header of tensor shapes and offsets, then raw bytes. It has no `__reduce__` and no opcode VM, so loading it cannot run code. ModelHawk recognizes it and reports `SAFE`. **Prefer `safetensors`; treat `.pkl`/`.pt`/`.bin` from untrusted sources as code.**

---

## Project layout

```
ModelHawk/
├─ modelhawk.py            # the scanner (importable library + CLI)
├─ make_samples.py         # offensive half: crafts harmless malicious samples
├─ demo.py                 # craft -> scan -> disassemble, in one command
├─ tests/test_modelhawk.py # self-test (both protocols, no-detonation, AST invariant)
├─ README.md
└─ LICENSE                 # MIT
```

## Limitations

- `STACK_GLOBAL` resolution uses a **recent-strings heuristic** (the last two pushed strings), the same pragmatic approach `picklescan` takes — not a full pickle stack-machine. Adversarial opcode reordering could evade it; a complete VM is the natural next step.
- `torch.*` / `numpy.*` are trusted as benign machinery to keep false positives low. A determined attacker abusing a gadget *inside* an allowlisted module wouldn't be flagged — gadget-chain analysis is future work.
- `joblib` files compressed with zlib or lz4 are reported as MEDIUM (opaque stream) instead of being scanned; decompress them to confirm.

## References

- CWE-502: Deserialization of Untrusted Data
- Python docs — *"the pickle module is not secure; only unpickle data you trust."*
- HuggingFace **safetensors** (the safe format) · Protect AI **modelscan** · Trail of Bits **fickling** · **picklescan**



## Security research & evaluation

- [Threat model](https://github.com/Pyhroff/ModelHawk/blob/main/docs/THREAT_MODEL.md)
- [Evaluation methodology](https://github.com/Pyhroff/ModelHawk/blob/main/docs/EVALUATION.md)

The scanner must never run what it inspects, so the evaluation covers scanner safety as well as detection quality.

## License

Released under the [MIT License](https://github.com/Pyhroff/ModelHawk/blob/main/LICENSE).
