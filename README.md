# ClawHunt #23140 — Moat 安全传输协议栈安全补丁（Security Patching · 网络协议栈 · 专家）

> 客户代发「数据采集试点」B6 Frontier Code 高难代码题。一单交一件：**一道完整的题**（任务 / 环境 / 参考解 / 100 分可执行 Rubric / 4 条 Blocking Criteria / 隐藏验收 / 强模型试做 / 来源授权），不是业务系统。

**一句话选题**：为自研多路复用安全传输协议栈 **Moat**（PSK 握手 + 加密包 + 重放窗口 + 单向流重组 + 流控 + PING/PONG）出题——修复五类根因：**握手 MAC 角色不分离/未校验、服务端在 Finished 前即建立并接受旧版明文、最低版本降级与 hello 篡改**；**包头未认证、固定 nonce 密钥流复用、双向同密钥、认证前更新重放窗口**；**流重叠后写覆盖、FIN 可缩短、发起方/流数不校验**；**收发两端流控失效**；**宽松解析与忽略 critical 帧**；交付 Harbor 1.4 题包、50 例隐藏验收、4 个注入缺陷、5 个校准变体与强模型真实试做判分。

- **交付仓库**：https://github.com/laisy25/clawhunt-23140-moat-protocol-stack （public；MIT + CC BY 4.0，覆盖 AI 训练/评测/改写）
- **相关作品**：`clawhunt-23180-vigil-runtime`（Security Patching · 并发运行时 · 专家）、`clawhunt-22836-sable-sandbox`（Security Patching · 编译器/解释器 · 专家）、`clawhunt-23100-kestrel-generators`、`clawhunt-23240-vellum-renderer`、`clawhunt-23266-eddy-stream`
- **编号映射**：平台任务号 **#23140** ↔ 标题中的客户侧子项 **#14127**；仓库、题面、verifier 与证据均按平台任务号 **#23140** 命名；任务原文（标题/说明/4 条验收）留档于 `harbor/instruction.md` 与 `TASK.md`。
- **来源与授权**：全原创、全合成；无第三方代码/数据/凭证/隐私；协议为教学/评测用自研协议（含明确文档化的合成 HMAC AEAD 构造）；依赖仅运行期标准库 + 测试期 `pytest`（MIT）；`identify.py --check` 与历史交付 0 实质重复（`evidence/identify_check.txt`）。见 `SOURCES_AND_LICENSES.md`。

## 一、验收对照（客户 4 条）

| 验收原文 | 交付物 | 关键证据 / 判分 |
| --- | --- | --- |
| 1. 一道完整的「网络协议栈 · Security Patching」题：任务、环境、参考解、Rubric、Blocking Criteria 齐全 | `TASK.md` / `harbor/instruction.md`（任务）；`harbor/environment/`（Dockerfile + starter：`moat/` 8 模块 ~1,000 行 + 31 公开 + 12 报告复现 + SPEC + 安全公告）；`harbor/solution/`（参考解 8 模块 + 21 项/98 断言回归 + `solve.sh`）；`RUBRIC.md`；`BLOCKING_CRITERIA.md`；`harbor/tests/`（Harbor 入口 + 50 例隐藏 + 4 注入缺陷 + 范围/质量/规范/测试质量检查） | 参考解 verifier **100.00/100、resolved=true、reward=1**（`evidence/verifier_reference.json`）；未修改基线 **47.20、reward=0**（`evidence/verifier_baseline.json`）；参考工作区 `64 passed`（`evidence/tests.txt`） |
| 2. Rubric 准确可执行，覆盖代码质量、测试质量、修改范围、代码规范 | `RUBRIC.md` 5 维 100 分：正确性 50（隐藏 32 + 公开 9 + 报告 9）/ **测试质量 15** / **代码质量 15** / **修改范围 10** / **代码规范 10**；`quality_check.py`、`test_quality.py`、`scope_check.py`、`style_check.py` 全自动判定；4 条 BC（正确性 / 范围 / 回归测试 / 质量规范底线） | 参考解 5 维全满；5 个校准变体分别触发对应 BC：改受保护文件 **96.00**、多留文件 **97.00**、禁导入 **98.00**（BC-2）；占位测试 **90.00**（BC-3）；超长行 **98.00**（BC-4）——全部 `reward=0`（`evidence/verifier_*.json`） |
| 3. 附至少一个主流强模型试做结果（输出与判分） | `MODEL_TRIAL.md`、`evidence/model_trial/`：提示原文、62 步完整 transcript、提交文件、diff、判分 JSON、reward、provenance | **DeepSeek V4.1 Flash Agent**（`deepseek-v4.1-flash-agent`）隔离沙箱真实试做：62 步/731 s，**50/50 隐藏、31/31 公开、12/12 报告、19 测试/138 断言、4/4 缺陷捕获**，C/D/E 全满 → **100.00/100、resolved=true、reward=1**；可用 `scripts/rescore_trial.py` 复放 |
| 4. 附来源与授权说明 | `SOURCES_AND_LICENSES.md`、`LICENSE`（MIT）、`LICENSE-DOCS.md`（CC BY 4.0）、`identify.py`、`evidence/identify*.txt`、`SHA256SUMS`、`evidence/MANIFEST.sha256` | 全原创、全合成；授权明确覆盖 AI 训练/评测/改写；无真实数据/凭证/隐私；`identify.py --check` 对比既有交付 **0 实质重复**；`tests/test_package.py` 校验来源/许可/校验和/证据一致性（12 项） |

## 二、题目设计：难在哪

Moat 是一个确定性的用户态安全传输协议栈：客户端/服务端共享 32 字节 PSK 与 8 字节连接 id；握手协商协议版本（1=加密，0=旧版明文，须显式允许）与接收限额；应用包使用 HMAC-SHA256 的 HKDF + encrypt-then-MAC，带 64 包滑动重放窗口；单向流支持乱序重组、FIN、流级/连接级流控与 `max_streams`；PING/PONG 不消耗流控额度。全部数据在内存中传递，无 socket / 定时器 / 重传，测试确定且快。

五个相互耦合的安全根因：

- **MOAT-2026-01 握手认证、状态机与降级**：基线 `server_mac`/`client_mac` 共用 `HMAC(psk, "moat/1 finished" ‖ 两个 nonce)`，不覆盖 cid/版本/限额/transcript → 可反射、可篡改 hello；服务端在发出 `SERVER_HELLO` 后就 `established=True` 且**不校验** `CLIENT_FINISHED` → 任意 32 字节即被接受，随后 `kind=2` 旧版明文帧被当作应用数据交付；服务端选**最低**公共版本（无视 `allow_legacy`）→ 旧版客户端被降级到明文；重放 `CLIENT_HELLO` 可重协商；限额只查负数。正确解须角色分离 MAC 覆盖完整 transcript、服务端验完 Finished 才建立、最高公共版本、严格限额校验、严格状态机拒绝重复/乱序握手消息。
- **MOAT-2026-02 包保护与重放**：基线 tag 只覆盖密文（包头未认证）→ 改 cid/epoch/kind/flags/pn、追加字节、超长包仍被接受；nonce 恒为 IV（忽略 pn）→ 每包复用密钥流；`derive_directional_keys` 双向同 key/IV → 客户端包可反射回自己并被处理；重放窗口在**认证前**更新且不记已见 pn → 重复包再次触发 PONG、伪造大 pn 的垃圾包即可污染窗口。正确解须 AAD=规范包头、nonce=IV⊕pn、双向独立密钥/IV、先认证后查/更新 64 包滑动窗口。
- **MOAT-2026-03 流重组与生命周期**：基线重叠后写覆盖（不报错）、允许越过 FIN 的数据、允许改小/改写 final size、不校验发起方奇偶与 `max_streams`。正确解须字节级一致性（相同重传幂等、冲突 → `stream_overlap`）、final size 一致且不可缩短（`stream_final_size`）、发起方奇偶 + 隐式打开低号流 + 流数上限。
- **MOAT-2026-04 流控**：基线发送端无视对端 `max_stream_data`/`max_data`，`open_stream` 无视 `max_streams`，接收端从不检查本地限额。正确解须发送前检查双额度（`WouldBlock` 不消耗 offset / 包号；额度处零长 FIN 允许）、接收端按**唯一字节**计费并在缓冲前拒绝（`FlowControlError`）。
- **MOAT-2026-05 线格式加固**：基线接受尾随字节/超长包、不校验 flags/cid/epoch/kind、不校验 STREAM/PING/PONG 载荷形状、接受空 body 与超帧数、忽略 critical 未知帧。正确解须严格规范解析：精确 `body_len`、≤1200 字节、≤32 帧、非空、保留位为 0、未知 critical → `ProtocolError("unknown_critical_frame")`、未知非 critical 跳过、结构错误关闭连接。

**隐藏验收**（50 例，6 组：handshake 11 / replay 6 / protect 8 / wire 7 / stream 10 / flow 8）使用与 starter **不同的 PSK、连接 id、nonce、包号、流布局与帧组合**，并通过 `hidden_support.Craft` 用捕获的握手字节按 SPEC 推导密钥、封装恶意但已认证的帧；**4 个注入缺陷**是参考解各回退一个根因域的"部分修复"（均通过公开 31/31，只在对应隐藏组/报告复现上失败），用于检验候选回归测试；`weak_tests` / `style_violation` / 三类 scope 变体用于校准 Blocking 与评分分布。

## 三、实跑结果（全部可复现）

| 对象 | 总分 | resolved / reward | 隐藏 | 公开 31 / 报告 12 | 回归测试 | 备注 |
| --- | --- | --- | --- | --- | --- | --- |
| 参考解（8 模块 + 21 项回归） | **100.00** | true / 1 | 50/50 | 31/31, 12/12 | 21 函数/98 断言，4/4 缺陷 | C=15, D=10, E=10 |
| 强模型试做 `deepseek-v4.1-flash-agent`（62 步/731 s） | **100.00** | true / 1 | 50/50 | 31/31, 12/12 | 19 函数/138 断言，4/4 缺陷 | C=15, D=10, E=10；`scripts/rescore_trial.py` 复放一致 |
| 未修改基线 | **47.20** | false / 0 | 5/50 | 31/31, 0/12 | 无 | A=12.20, B=0, C=15, D=10, E=10；BC-1/BC-3 ❌ |
| 注入缺陷 `fault_handshake` | 76.02 | false / 0 | 43/50 | 31/31, 6/12 | 参考回归失败 5 项 | 隐藏 handshake 4/11 |
| 注入缺陷 `fault_replay_aad` | 78.38 | false / 0 | 42/50 | 31/31, 10/12 | 参考回归失败 6 项 | replay 0/6、protect 6/8 |
| 注入缺陷 `fault_stream` | 73.90 | false / 0 | 35/50 | 31/31, 10/12 | 参考回归失败 6 项 | stream 2/10、flow 1/8 |
| 注入缺陷 `fault_flow_control` | 79.13 | false / 0 | 42/50 | 31/31, 11/12 | 参考回归失败 4 项 | flow 1/8、stream 9/10 |
| 校准：改受保护文件 / 越界新增 / 禁导入 | 96.00 / 97.00 / 98.00 | false / 0 | 50/50 | 31/31, 12/12 | 参考回归 4/4 | BC-2 ❌ |
| 校准：占位测试 / 超长行 | 90.00 / 98.00 | false / 0 | 50/50 | 31/31, 12/12 | 4/4 / 4/4 | BC-3 ❌ / BC-4 ❌ |

**复跑**（无需 Docker；同一 `run_verifier.py` 即 Harbor `test.sh` 入口）：

```bash
python scripts/run_local_check.py        # 重建全部 evidence（参考/基线/4 缺陷/5 变体/回归捕获）
python scripts/rescore_trial.py          # 复放强模型提交并核对 100.00
python harbor/tests/verifier/run_verifier.py --submission <workspace> --out result.json --reward-dir <dir>
python -m pytest -q                      # 交付包自检 12 项（含 SHA256SUMS/证据一致性）
```

## 四、仓库结构

```text
TASK.md / harbor/instruction.md     题面（约定一致）
RUBRIC.md                           5 维 100 分可执行 Rubric
BLOCKING_CRITERIA.md                BC-1 正确性 / BC-2 范围 / BC-3 回归测试 / BC-4 质量规范底线
SOURCES_AND_LICENSES.md             来源、合成数据、授权与合规
MODEL_TRIAL.md                      强模型试做协议、输出、判分与解读
harbor/
  task.toml, environment/Dockerfile, tests/test.sh, solution/solve.sh
  environment/workspace/            starter（moat/、docs/SPEC.md、docs/SECURITY_ADVISORY.md、tests/、README、pyproject、pytest.ini）
  solution/                         参考解（moat/ 8 模块、tests/test_regression.py 21 项）
  tests/verifier/                   run_verifier.py、hidden_runner.py、hidden_cases.py（50）、hidden_support.py、
                                    scope_check.py、quality_check.py、style_check.py、test_quality.py、
                                    manifest.json、faults/（4 个注入缺陷完整 overlay）
scripts/                            run_local_check.py、build_faults.py、make_manifest.py、make_sha256sums.py、
                                    collect_trial.py、rescore_trial.py、model_trial_runner.mjs
tests/test_package.py               交付包自检 12 项
evidence/                           INDEX.md、verifier_*、tests*.txt、mutants.*、hidden_*、identify*.txt、
                                    model_trial/、reward_*/、summary.json、SHA256 清单
```

## 五、安全设计要点（参考解）

- **S1 握手**：`handshake.py` 以 `b"moat/1 server finished"` / `b"moat/1 client finished"` 角色分离标签，`server_mac` 覆盖 `cid‖CLIENT_HELLO‖SERVER_HELLO 字段`，`client_mac` 追加 `server_mac`；`select_version` 取服务端支持集合内最高公共版本；`validate_limits` 限定 `1..2^20` / `1..64`；服务端仅在校验 `CLIENT_FINISHED` 后建立；`_server_handshake`/`_client_handshake` 严格状态机，重复/乱序/已建立后握手消息 → `bad_state`。
- **S2 包保护**：`crypto.py` 的 `seal/unseal` 把 17 字节规范包头作为 AAD、`nonce = IV⊕pn`、`c2s`/`s2c` 独立 key+IV；`session.py` 先验 tag 再更新 64 位滑动位图窗口（重复/过旧/过远丢弃；乱序窗口内各接受一次）；`connection.receive` 严格校验长度/`body_len`/flags/cid/epoch/kind，并对未认证/重放包静默丢弃。
- **S3 流与流控**：`streams.py` 按"发起方 → 流数/隐式打开 → 每流额度 → final size → 冲突合并 → 连接额度"顺序校验；`send` 先查双额度再改状态（`WouldBlock` 不消耗 offset/包号，额度处零长 FIN 允许）；`open_local` 受对端 `max_streams` 限制；`recv_stream` 只读对端流，隐式打开的流返回 `b""`。
- **S4 线格式**：`wire.py` 规范解码：非空、≤32 帧、精确帧长、STREAM 载荷 ≥8、PING/PONG 恰 4 字节、保留位为 0、未知 critical 帧 → `unknown_critical_frame`、未知非 critical 跳过、尾部残缺 → `malformed_frames`。
- **不可硬编码**：隐藏用例使用独立 PSK/CID 与随机化形状；`craft_for` 用真实握手捕获的字节推导密钥；拒绝实现按 cid/流号/包号/测试名特判。

## 六、环境与局限（如实声明）

- **本机无 Docker**：`harbor/environment/Dockerfile`（`python:3.12-slim` + `pytest==9.2.0`）已编写但**未构建**；`harbor/tests/test.sh` 未在容器内执行。全部证据由同一 `harbor/tests/verifier/run_verifier.py` 在 **Windows 11 x64 / Python 3.14.0 / pytest 9.2.0** 本地等价验证；参考解与静态检查仅用 Python ≥ 3.10 标准库，未在 3.12 镜像内实跑。
- **强模型试做**：仅 1 次 `deepseek-v4.1-flash-agent`（本机网关唯一可用的强 agent 模型；其它厂商模型返回 403 `INSUFFICIENT_BALANCE`），62 步/731 s，按原样工作区判分 **100.00 / resolved=true**；未运行/未编造其它模型成绩。
- **协议定位**：Moat 是教学/评测用自研协议，AEAD 为 SPEC 明确文档化的合成 HMAC-SHA256 构造，不是标准密码套件；无重传/拥塞控制/密钥更新/连接迁移，不在本单范围。
- **评分权重**：正确性 50 偏重隐藏黑盒（≥45/50 过 BC-1）；测试质量 15 允许 3/4 缺陷捕获过 BC-3（4/4 满分）；代码质量 15 设 C≥12 底线（允许失 3 分），代码规范 E 必须 10/10。

## 七、许可

- 代码（`moat/**`、`harbor/**`、`tests/**`、`scripts/**`、`identify.py`）：**MIT**（`LICENSE`）。
- 文档与题面：**CC BY 4.0**（`LICENSE-DOCS.md`）。
- 合成数据与试做输出：CC0 / CC BY 4.0 兼容。
- 两种授权均明确覆盖 AI 模型训练、评测与改写加工；详见 `SOURCES_AND_LICENSES.md`。
