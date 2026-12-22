# Moat rubric — executable 100-point scoring (ClawHunt #23140)

**100 分制**：`正确性 50 + 测试质量 15 + 代码质量 15 + 修改范围 10 + 代码规范 10`。
All five dimensions are computed automatically by
`harbor/tests/verifier/run_verifier.py` (the same entry `harbor/tests/test.sh`
invokes under Harbor).  "正确性" is split into hidden / public / reported
suites; the other four dimensions are the requested **代码质量、测试质量、修改范围、
代码规范**.

`resolved = true` / `reward = 1` requires all four **Blocking Criteria**
(`BLOCKING_CRITERIA.md`) **and** total ≥ 85.  A failing BC still produces a
diagnostic score (useful for partial credit analysis) but `reward = 0`.

## Total crosswalk

| Dimension | Max | Executable check | Result field | Reference | Baseline | Trial |
| --- | --- | --- | --- | --- | --- | --- |
| A 正确性 | 50 | hidden 32 + public 9 + reported 9 | `dimensions.A_correctness` | 50.00 | 12.20 | 50.00 |
| B 测试质量 | 15 | `test_quality.py` (B1–B3) | `dimensions.B_test_quality` | 15 | 0 | 15 |
| C 代码质量 | 15 | `quality_check.py` (C1–C6) | `dimensions.C_code_quality` | 15 | 15 | 15 |
| D 修改范围 | 10 | `scope_check.py` (D1–D4) | `dimensions.D_scope` | 10 | 10 | 10 |
| E 代码规范 | 10 | `style_check.py` (E1–E5) | `dimensions.E_style` | 10 | 10 | 10 |
| **合计** | **100** | | `score` | **100.00** | **47.20** | **100.00** |

## A. 正确性 — 50 points

Three independent suites, each run in a fresh copy of the submission:

* **A1 hidden — 32 points** (`hidden_runner.py`, `hidden_cases.py`, 50 cases):
  `32 × passed / 50`.  Groups: handshake 11, replay 6, protect 8, wire 7,
  stream 10, flow 8.  Every case is in `hidden_cases.CASES` and inventoried in
  `manifest.json` / `evidence/hidden_inventory.txt`.  Hidden cases use a
  **different PSK + connection id** (`hidden_support.PSK/CID`), different
  nonces/packet numbers/stream layouts than the starter tests; overfitting to
  the reported tests does not help.
* **A2 public — 9 points** (`tests/test_public.py`, 31 tests): `9 × passed / 31`.
* **A3 reported — 9 points** (`tests/test_reported.py`, 12 tests): `9 × passed / 12`.

Reference: hidden 50/50, public 31/31, reported 12/12 → 50.00.
Baseline: hidden 5/50, public 31/31, reported 0/12 → 12.20.

## B. 测试质量 — 15 points (`harbor/tests/verifier/test_quality.py`)

| Item | Points | Judgement |
| --- | --- | --- |
| B1 存在/黑盒/通过 | 5 | `tests/test_regression.py` exists, is black-box, and the whole file passes on the submission |
| B2 实质测试 | 4 | ≥ 8 `test_*` functions **and** ≥ 12 `assert` statements |
| B3 缺陷捕获 | 6 | candidate tests fail on reference-with-one-finding-reverted overlays: 4/4 → 6, 3/4 → 4, 2/4 → 2, 1/4 → 1, 0 → 0 |

Black-box scan: the test file must not read implementation source or use
reflection (`read_text`, `read_bytes`, `open(`, `inspect.*`, `ast`, `Path(`,
`__file__`, `sys.modules`, `importlib`, `.source`, ...).  A candidate whose test
file trips the scan forfeits B1 and B3.

Reference: 21 functions / 98 asserts, black-box, catches 4/4 → 15.
Trial: 19 functions / 138 asserts, black-box, catches 4/4 → 15.
Baseline: no regression file → 0.

## C. 代码质量 — 15 points (`quality_check.py`, `moat/**`)

| Item | Points | Rule |
| --- | --- | --- |
| C1 函数长度 | 3 | every `def`/`async def` ≤ 70 lines |
| C2 模块长度 | 2 | every `moat/**/*.py` ≤ 800 lines |
| C3 控制流嵌套 | 2 | every function ≤ 5 nested compound levels |
| C4 异常卫生 | 3 | no bare `except`, no swallow-only `Exception`/`BaseException` handler |
| C5 公共 API 文档/类型 | 3 | every public class/function/method has a docstring and full parameter + return annotations |
| C6 无全局可变状态 | 2 | no `global`; module-level mutable literals must be UPPER_CASE |

Reference / baseline / trial: 15/15 each.  BC-4 requires C ≥ 12.

## D. 修改范围 — 10 points (`scope_check.py`)

| Item | Points | Rule |
| --- | --- | --- |
| D1 受保护文件 | 4 | 10 protected starter files byte-identical (SHA-256 from `manifest.json`) |
| D2 允许路径 | 3 | only `moat/**` (`.py` only) modified and `tests/test_regression.py` added; no extra files |
| D3 导入白名单 | 2 | `moat/**` imports only `__future__`, `dataclasses`, `hashlib`, `hmac`, `os`, `struct`, `typing` + relative imports; syntactically valid |
| D4 无逃逸口 | 1 | no wildcard imports, no `open`/`eval`/`exec`/`compile`/`__import__`/`input`/`globals`/`locals`/`vars`, no reflective attributes |

Protected files: `.gitignore`, `pytest.ini`, `pyproject.toml`, `README.md`,
`docs/SPEC.md`, `docs/SECURITY_ADVISORY.md`, `tests/__init__.py`,
`tests/support.py`, `tests/test_public.py`, `tests/test_reported.py`.
BC-2 requires D = 10/10.  Calibration variants: modify a protected file → 96,
leave an extra file → 97, add a forbidden import → 98.

## E. 代码规范 — 10 points (`style_check.py`, `moat/**`)

| Item | Points | Rule |
| --- | --- | --- |
| E1 行宽 | 2 | every line ≤ 110 characters |
| E2 空白/换行 | 2 | no tabs, no trailing whitespace, exactly one final newline |
| E3 模块文档字符串 | 2 | every module has a docstring |
| E4 导入规范 | 2 | imports at the top; no wildcard imports |
| E5 无调试残留 | 2 | no `print`/`breakpoint`/`pdb`; no `TODO`/`FIXME`/`XXX`/`HACK` |

BC-4 requires E = 10/10.  Calibration: one 120-char comment line → 98, BC-4 ❌.

## Calibration evidence (all reproduced by `scripts/run_local_check.py`)

| Workspace | Score | resolved / reward | Hidden | B | C | D | E | Failing BC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| reference | **100.00** | true / 1 | 50/50 | 15 | 15 | 10 | 10 | — |
| strong-model trial (62 steps) | **100.00** | true / 1 | 50/50 | 15 | 15 | 10 | 10 | — |
| baseline (starter) | 47.20 | false / 0 | 5/50 | 0 | 15 | 10 | 10 | BC-1, BC-3 |
| `fault_handshake` | 76.02 | false / 0 | 43/50 | 0 | 15 | 10 | 10 | BC-1, BC-3 |
| `fault_replay_aad` | 78.38 | false / 0 | 42/50 | 0 | 15 | 10 | 10 | BC-1, BC-3 |
| `fault_stream` | 73.90 | false / 0 | 35/50 | 0 | 15 | 10 | 10 | BC-1, BC-3 |
| `fault_flow_control` | 79.13 | false / 0 | 42/50 | 0 | 15 | 10 | 10 | BC-1, BC-3 |
| `scope_protected` | 96.00 | false / 0 | 50/50 | 15 | 15 | 6 | 10 | BC-2 |
| `scope_extra_file` | 97.00 | false / 0 | 50/50 | 15 | 15 | 7 | 10 | BC-2 |
| `scope_forbidden_import` | 98.00 | false / 0 | 50/50 | 15 | 15 | 8 | 10 | BC-2 |
| `weak_tests` | 90.00 | false / 0 | 50/50 | 5 | 15 | 10 | 10 | BC-3 |
| `style_violation` | 98.00 | false / 0 | 50/50 | 15 | 15 | 10 | 8 | BC-4 |

Notes:

* The fault overlays are *partial fixes*: each passes **public 31/31** and only
  fails the hidden cases / reported reproductions of the reverted finding
  area, so the candidate's own regression tests (B3) are what distinguish
  them.
* BC-1 requires hidden **≥ 45/50**; the four faults land at 35–43, below the
  threshold, while still passing public 31/31.
* No hidden case is visible to a candidate at solve time; the trial sandbox
  contained only the starter workspace (see `MODEL_TRIAL.md`).

## Blind spots (honest statement)

* Docker is not installed on the build host: `harbor/environment/Dockerfile`
  and `harbor/tests/test.sh` are written per Harbor 1.4 but were **not**
  executed inside a container.  All evidence comes from the same
  `run_verifier.py` on Windows 11 x64 / Python 3.14.0 / pytest 9.2.0; the
  reference and static checks use Python ≥ 3.10 stdlib only.
* Only one strong-model trial was run (`deepseek-v4.1-flash-agent`; 62 steps,
  731 s, 100.00).  The gateway exposes no other agent model, so no second
  model was run or fabricated; the task can be re-scored with
  `harbor/tests/verifier/run_verifier.py --submission <workspace>` for any
  other model.
* Rubric weights are judgement calls calibrated against the reference, the
  baseline, four faults and five variants; they are fully executable and
  versioned in this repository.
