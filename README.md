# 虚拟网关换机断时长 · 单 VLAN 演练台

旧路由器退役前，用一个 **FastAPI + 本机 UDP 以太网帧隧道**的单 VLAN 演练，
测量虚拟网关从旧机切换到新机时业务中断多久。两台路由器共用同一个虚拟 MAC/IP；
交换机按**实收帧的源 MAC** 学习端口，未知单播泛洪；可在 `/docs` 设置探测/切换时刻、
MAC 表项老化时间与无偿 ARP（GARP）发包上限，并可模拟首份通告丢失（丢帧仍占额度）。
恢复时长只以**切换后发出的探测**为准，按主机收到的**首个匹配应答**计算；
全程无应答则明确报“尚未恢复”。

同一套 UDP 帧隧道还承载了**管理口改址演练**：同一管理 VLAN 内设两个样例管理口
（不同初始 IPv4/MAC），从 `/docs` 选一口填新地址，由该口经本机 UDP **实发**
RFC 5227 ARP Probe 以太网帧；探测窗内收到其他口以新地址为发送方 IPv4 的 ARP 帧即
拒绝改址并返回对方 MAC，等候期间继续应答旧地址；探测窗无冲突才换址，之后只应答
新地址，失败保留旧地址。两口并行争用同一地址时，把实收同址 Probe 判为争用，
保证同一地址最多一口启用。样例网管主机可发 ARP 查询，接口返回实收应答。

---

## 1. 实现概览

### 1.1 拓扑与身份

一次演练在 `127.0.0.1` 上建立 6 个临时 UDP 端点（端口由操作系统分配，演练结束即关闭），
UDP 数据报的载荷就是**完整的 Ethernet II 帧字节**（不是 JSON 包装的“帧描述”）：

```
探测主机 H   MAC 02:10:00:00:00:0a   IP 192.168.10.10
   │  UDP（原始 Ethernet 帧）
   ▼
交换机 S    三个端口各一个 UDP 端点
   ├─ P0 (p0_host)  ↔ 主机 H
   ├─ P1 (p1_old)   ↔ 旧路由器 R_old   （初始 active）
   └─ P2 (p2_new)   ↔ 新路由器 R_new   （切换后 active）

R_old / R_new 共用：虚拟 MAC 02:00:00:00:00:01，虚拟 IP 192.168.10.1
```

代码模块：

| 文件 | 职责 |
| --- | --- |
| `app/frames.py` | 标准库手工编解码 Ethernet II / IPv4 / ICMP Echo / ARP（含 RFC1071 校验和）、构造探测帧、无偿 ARP 与 RFC 5227 ARP Probe |
| `app/models.py` | `DrillConfig` 参数模型（带中文说明、范围与调度校验）、结果模型与管理口改址/ARP 查询模型 |
| `app/engine.py` | UDP 端点、交换机 MAC 学习/老化/泛洪/精确转发、主机应答匹配、路由器应答、探测与 GARP 时间线、恢复度量与计数 |
| `app/mgmt.py` | 管理 VLAN：两个样例管理口的改址状态机（ARP Probe 探测窗、冲突/争用裁决、换址与 Announce）、迷你交换机、样例网管主机 ARP 查询 |
| `app/main.py` | FastAPI 路由：`/docs`（本地托管 Swagger UI）、`/` 控制台、`/health`、`/api/drills*`、`/api/mgmt*`（含 lifespan 装配管理 VLAN） |
| `app/dashboard.py` | 无外部依赖的内置控制台页面（演练参数表单 + 四个场景预设 + 实时事件/探测/MAC 表 + 管理口改址面板） |
| `app/static/swagger/` | 本地化的 Swagger UI 资源（离线 `/docs` 可用） |
| `scripts/selftest.py` | 换机演练验收自测：4 个场景、52 条断言，支持 HTTP 与 `--inprocess` 两种模式 |
| `scripts/selftest_mgmt.py` | 管理口改址验收自测：6 组场景、61 条断言（帧结构/成功改址/占用拒绝/并行+串行争用/ARP 查询/接口校验），支持 HTTP 与 `--inprocess` |
| `scripts/run_selftest.sh` | Docker Compose 一键起服务并在容器内顺序跑两套自测；无 Docker 时回退到 HTTP 自测 |
| `Dockerfile` / `docker-compose.yml` | 容器化启动（`python:3.12-slim` + 固定依赖版本） |

### 1.2 交换机行为（严格按题意）

1. **初始学习真实发生**：演练 t≈0 时旧机先发一份基线无偿 ARP，帧经 UDP 到达交换机 P1，
   交换机按其源 MAC 学到 `02:00:00:00:00:01 → P1`（事件 `mac_learned`），不是直接写死表项。
   该基线 GARP 同时被泛洪到主机，主机据此建立虚拟网关 ARP 缓存。
2. **源 MAC 学习**：交换机对每个实收帧都用 Ethernet 源 MAC 更新学习表；
   同端口重复帧刷新老化计时；MAC 出现在新端口时记录 `mac_moved`（含旧/新端口与迁移前年龄）。
3. **转发**：
   - 广播/组播（含 GARP、ARP 请求）→ 除入端口外所有端口泛洪（`switch_flood_broadcast`）；
   - 已知单播且未老化 → 只从学习端口精确转发（`switch_forward`，路径记为 `forward:p1_old` 等）；
   - 表项缺失或超过 `aging_s` → 删除表项并按**未知单播泛洪**（`switch_flood_unknown`，
     路径记为 `flood_unknown_unicast`），同时发送到 P1 与 P2。
4. **老化**：后台 reaper 每 `clamp(aging_s/20, 0.02, 0.2)s` 扫描一次；查表时也做懒老化；
   老化事件为 `mac_aged` / `mac_aged_on_lookup`。
5. **切换语义（关键建模选择）**：到达 `switch_at_s` 时旧机停止应答（UDP 端点仍在但处理函数直接返回），
   新机以同一 VMAC/VIP 接管。演练**不**模拟“端口 down 后交换机立即清 MAC 表/拓扑变更通知”，
   因此 `VMAC→P1` 这个陈旧表项会保留到被新机 GARP 迁移或自然老化——这正是题目第三个自测
   “额度用尽后的老化”成立的前提，也与“交换机按实收帧源 MAC 学习”的描述一致。

### 1.3 探测、GARP 时间线与度量口径

- 探测网格：`t_k = probe_start_s + k·probe_interval_s`，`t_k ≤ probe_stop_s`；
  每帧是标准 Ethernet/IPv4/ICMP Echo Request（ICMP 序号=演练探测序号，载荷 `GVPN+seq+mono`），
  目的为 VMAC/VIP；路由器收到后回 Echo Reply（源 MAC 恒为 VMAC）。
- GARP 调度：切换实际时刻后，按 `garp_start_offset_s` 与 `garp_interval_s` 发送最多 `garp_max` 份。
  `garp_sent` 在“新机调用发送”时立即 +1；若 `lose_first_garp=true` 且是第 1 份，
  则在链路层直接丢弃（不发往交换机），`garp_lost += 1` 并记录 `garp_lost_before_switch`，
  **丢帧照样占用额度**；到达交换机 P2 的 GARP 才计 `garp_delivered` 并触发学习/迁移。
- **恢复判定**：只有 `sent_mono ≥ 实际切换时刻` 的探测标记为 `post_switch`；
  主机收到与某条切换后探测序号匹配的首个 Echo Reply 时触发 `recovery_detected`：
  - `recovery_seconds_from_switch = 首个应答到达时刻 − 切换实际执行时刻`（主指标）；
  - 另给 `recovery_seconds_from_first_probe` 作参考；
  - `lost_probes_before_recovery` 在恢复瞬间快照：此前已发但仍无应答的切换后探测数；
  - 演练结束（`probe_stop_s + 1s` 收包宽限）时再统计 `probes_unanswered_after_switch`；
  - 始终无匹配应答：`recovered=false`、三个时间/序号字段为 `null`，`message="尚未恢复……"`。
- 所有时间戳都是相对演练启动 `t0` 的真实 monotonic 秒；调度用绝对目标时刻唤醒，避免漂移累积。
  本机 UDP 往返为亚毫秒级（事件中 RTT 约 0.3–0.7 ms），因此实测恢复时长主要由
  “GARP 间隔 / 探测网格 / 老化时间”这些配置节奏决定。

### 1.4 从 `/docs` 设置参数

启动后打开 <http://localhost:8000/docs>（Swagger UI 资源已本地化，离线可用），
对 `POST /api/drills` 点 **Try it out**，请求体即 `DrillConfig`：

| 参数 | 默认 | 含义 |
| --- | --- | --- |
| `probe_start_s` | `0.3` | 探测开始时刻（相对演练启动，秒） |
| `probe_interval_s` | `0.4` | 探测帧间隔（秒） |
| `probe_stop_s` | `12.0` | 停止发送探测的时刻（含该网格点） |
| `switch_at_s` | `4.0` | **换机切换时刻（秒）** |
| `aging_s` | `5.0` | **交换机 MAC 表项老化时间（秒）** |
| `garp_max` | `3` | **新机无偿 ARP 发包上限（份，含丢失）**，0=不发 |
| `garp_interval_s` | `0.5` | 相邻 GARP 间隔（秒） |
| `garp_start_offset_s` | `0.0` | 切换后首份 GARP 的额外延迟（秒） |
| `lose_first_garp` | `false` | **模拟首份 GARP 在到达交换机前丢失（仍占额度）** |

校验：时间/间隔范围、`probe_stop_s ≥ probe_start_s`，且切换时刻之后必须至少有一个探测网格点，
否则返回 `422` 与中文原因。也可用根页面 <http://localhost:8000/> 的表单和四个场景预设操作。

curl 示例（场景③：额度 1 + 首份丢失 + 老化 2s）：

```bash
curl -s -X POST http://localhost:8000/api/drills \
  -H 'Content-Type: application/json' \
  -d '{"probe_start_s":0.2,"probe_interval_s":0.3,"probe_stop_s":7.4,
       "switch_at_s":1.5,"aging_s":2.0,"garp_max":1,
       "garp_interval_s":0.5,"lose_first_garp":true}'
# -> {"drill_id":"11413d143cf3","status":"running","result_url":"/api/drills/11413d143cf3",...}

curl -s http://localhost:8000/api/drills/11413d143cf3 | python3 -m json.tool
```

---

## 2. 管理口改址演练（ARP Probe / Announce）

### 2.1 拓扑与身份

管理 VLAN（`192.168.20.0/24`）在 `127.0.0.1` 上另建 **4 个临时 UDP 端点**
（与换机演练的端点互不影响，进程启动即建立、关闭即回收），载荷同样是**完整
Ethernet II 帧字节**：

```
样例网管主机 NMS   MAC 02:20:00:00:00:fe   IP 192.168.20.254
   │  UDP（原始 Ethernet 帧）
   ▼
管理交换机 MSW   端口 PH(nms) / PA(mgmt-a) / PB(mgmt-b)
   │                    │                          │
   ▼                    ▼                          ▼
 网管主机          管理口 mgmt-a               管理口 mgmt-b
              MAC 02:20:00:00:00:01        MAC 02:20:00:00:00:02
              初始 IP 192.168.20.11        初始 IP 192.168.20.12
```

两口初始 IPv4 与 MAC 均不同；MAC 固定不变，改址只改 IPv4。迷你交换机按实收帧
源 MAC 学习端口，广播帧（ARP 请求/GARP/Probe）向除入端口外所有端口泛洪，
已知单播按 MAC 表精确转发。

### 2.2 改址协议（严格按题意，参照 RFC 5227）

1. **选口填新地址**：`POST /api/mgmt/ports/{port_id}/change-address`，端口取
   `mgmt-a` / `mgmt-b`（先 `GET /api/mgmt/ports` 查看两口当前地址/状态）。
   新地址必须在管理 VLAN 子网内且为可用主机地址，否则 `422`。
2. **实发 ARP Probe**：该口通过本机 UDP 实发承载 ARP Probe 的以太网帧——
   以太网目的 `ff:ff:ff:ff:ff:ff`、ARP Request、**SPA=0.0.0.0**、SHA=本口 MAC、
   **TPA=拟用新地址**（帧长固定 42 字节，自测逐字节核对）。默认发 3 份、
   每份间隔 0.2s，间隔即该份 Probe 之后的冲突观察窗。
3. **等候期间继续应答旧地址**：探测窗内该口 `current_ip` 尚未切换，对旧地址的
   ARP 请求照常单播应答（自测在探测进行中实发查询验证）。
4. **冲突拒绝（占用）**：探测窗内收到**其他口以新地址为发送方 IPv4（SPA）**的
   ARP 帧（占用者的 GARP/应答/请求），立即拒绝改址，结果 `success=false` 并带回
   **对方 MAC**（`conflict_mac`，可识别时附带 `conflict_port_id`），本口保留旧地址。
   现占用者收到针对自己地址的 Probe 时，还会按 RFC 5227 发一份广播防御 GARP。
5. **无冲突才换址**：探测窗结束未发现冲突 → 原子更新 `current_ip`，随后发
   ARP Announce（SPA=TPA=新地址的无偿 ARP，默认 2 份）；**之后只应答新地址**，
   旧地址不再应答（自测用网管 ARP 查询双向核对）。
6. **两口争用同一地址**：
   - *先后探测（串行）*：先成功的口启用地址；后探测的口收到占用者以新地址为 SPA
     的 ARP 帧，按第 4 步拒绝并返回先启用者 MAC。
   - *并行探测*：两口几乎同时对同一空闲地址发 Probe，双方都会收到对方的
     **同址 Probe（SPA=0.0.0.0, TPA 相同）**。RFC 5227 规定探测窗收到同址 Probe
     即视为冲突；为保证结果可重复且“同一地址最多一口启用”，实现以 **MAC 字典序
     确定性裁决**：MAC 较小者忽略该 Probe 继续探测并最终启用，较大者把实收 Probe
     判为争用、拒绝改址并返回竞争口 MAC。两口各自一把异步锁，同口重复请求返回
     `409 MgmtBusy`，异口请求可真正并行。
7. **网管核对**：`POST /api/mgmt/arp-query` 让样例主机广播 ARP Request，接口返回
   **实收应答**的逐字段解析（SHA/SPA/THA/TPA/opcode）；超时无应答明确返回
   `answered=false` 而非伪造结果。全过程逐帧事件在 `GET /api/mgmt/events` 可审计。
   `POST /api/mgmt/reset` 可把两口恢复初始 IPv4，便于重复演示/自测。

### 2.3 `/docs` 与 curl 示例

打开 <http://localhost:8000/docs>，在 `mgmt` 标签下找到管理口接口直接 **Try it out**；
根页面 <http://localhost:8000/> 底部也有“管理口改址”面板（含一键并行争用按钮）。

```bash
# 查看两口当前 IPv4/MAC/状态
curl -s http://localhost:8000/api/mgmt/ports | python3 -m json.tool

# mgmt-a 改址到 192.168.20.21（无冲突 → 成功）
curl -s -X POST http://localhost:8000/api/mgmt/ports/mgmt-a/change-address \
  -H 'Content-Type: application/json' \
  -d '{"new_ip":"192.168.20.21","probe_count":3,"probe_interval_s":0.2}'

# 网管主机核对当前地址（返回实收 ARP 应答）
curl -s -X POST http://localhost:8000/api/mgmt/arp-query \
  -H 'Content-Type: application/json' -d '{"target_ip":"192.168.20.21"}'

# mgmt-b 抢占同一地址 → 拒绝，返回占用方 MAC，B 保留旧地址
curl -s -X POST http://localhost:8000/api/mgmt/ports/mgmt-b/change-address \
  -H 'Content-Type: application/json' -d '{"new_ip":"192.168.20.21"}'

# 恢复初始地址
curl -s -X POST http://localhost:8000/api/mgmt/reset
```

成功/冲突的结构化样本见 [`docs/sample-mgmt-change-success.json`](docs/sample-mgmt-change-success.json)
与 [`docs/sample-mgmt-change-conflict.json`](docs/sample-mgmt-change-conflict.json)。

---

## 3. 启动方式

### 3.1 Docker Compose（题目要求的首选方式）

```bash
cd /workspace
docker compose up --build        # 构建并后台启动；端口 8000，带 healthcheck
# 浏览器打开
#   http://localhost:8000/docs   （设参、发起演练）
#   http://localhost:8000/       （控制台）
docker compose logs -f app
docker compose down              # 停止
```

一键自测（构建/启动 → 等 `/health` → 容器内顺序跑换机 52 条 + 管理口 61 条断言）：

```bash
./scripts/run_selftest.sh
# 或手动：
docker compose exec -T app python scripts/selftest.py
docker compose exec -T app python scripts/selftest_mgmt.py
```

### 3.2 无 Docker 时本地运行（本仓库实测采用的方式）

```bash
python3 -m venv .venv && . .venv/bin/activate   # 或 pip install --user 配合 --break-system-packages
pip install -r requirements.txt
python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000
# 另一个终端：
python3 scripts/selftest.py                      # 换机演练 HTTP 全链路自测（4 场景 52 断言）
python3 scripts/selftest.py --inprocess          # 不启服务，直接跑引擎（开发期快速核对）
python3 scripts/selftest.py --scenario aging     # 只跑场景③
python3 scripts/selftest_mgmt.py                 # 管理口改址 HTTP 自测（6 组 61 断言）
python3 scripts/selftest_mgmt.py --inprocess     # 管理口改址进程内自测
```

> 说明：本交付环境的沙箱内**没有 Docker 守护进程/CLI、没有 root/sudo，且禁止 user namespace**
> （`unshare -Urn` → Operation not permitted，无 `newuidmap`），因此无法在该沙箱内真正执行
> `docker compose up`。第 4 节的实测是用与 `Dockerfile` 的 `CMD` **完全相同**的 uvicorn 命令、
> 以 `requirements.txt` 中固定的同一组依赖版本（宿主 Python 3.11.2）实跑取得的；
> Compose/YAML/Dockerfile 已做语法与配置核对。在任一装有 Docker Compose 的机器上按 3.1 即可复现。

---

## 4. 实测结果

验收脚本 `scripts/selftest.py` 对运行中的 FastAPI 服务做 HTTP 自测：先核对 `/health`、
`/docs`（200 且含 Swagger UI）、`/openapi.json` 路径，再顺序执行 4 个场景并逐条断言。
完整原始输出见 [`docs/selftest-http-output.txt`](docs/selftest-http-output.txt)；
场景③的完整结构化样本见 [`docs/sample-aging-result.json`](docs/sample-aging-result.json)。

**最终一次结果：4 场景 / 52 条断言，通过 52，失败 0，退出码 0。**

| 场景 | 关键配置 | 实测恢复时长 | 恢复探测 | GARP 实发/到达/丢失 | 恢复前丢失探测 | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| ① 正常换机 | switch=2.0s，aging=6s，cap=3，间隔0.5s，不丢首份 | **0.301 s** | `#6`（2.30s，切换后首个探测点） | 3 / 3 / 0 | 0 | ✅ 首份 GARP@2.0s 即把 VMAC 迁到 P2，`#6` 经 `forward:p2_new` 应答 |
| ② 首份通告丢失 | 同上网格，cap=2，`lose_first_garp=true` | **0.7003 s** | `#7`（2.70s） | 2 / 1 / **1** | **1**（`#6`@2.3s 仍走 `forward:p1_old`） | ✅ 首份@2.0s 链路丢失且占额；第二份@2.5s 到达触发 `mac_moved P1→P2`；`#7` 恢复 |
| ③ 额度用尽后老化 | switch=1.5s，aging=2.0s，cap=1，`lose_first_garp=true` | **1.9999 s** | `#12`（3.50s，路径 `flood_unknown_unicast`） | 1 / 0 / **1** | **6**（`#6`–`#11`，1.7–3.2s 均 `forward:p1_old` 无应答） | ✅ 唯一 GARP 丢失、额度耗尽；VMAC 表项@3.427s 老化；`#12`@3.5008s 泛洪到 P1+P2，新机应答并在 P2 重新学到 VMAC，@3.5009s 恢复 |
| ④ 始终无应答 | switch=1.0s，aging=60s，cap=0 | **null（尚未恢复）** | `null` | 0 / 0 / 0 | 8（切换后 8 个探测全部走 `forward:p1_old`） | ✅ `recovered=false`，报文“尚未恢复……”，无 `recovery_detected` 事件 |

场景③的真实事件时间线（摘自 `docs/sample-aging-result.json`，drill `11413d143cf3`）：

```
 0.023  mac_learned                 VMAC -> P1-旧机侧   （旧机基线 GARP 实收学习）
 1.501  switchover                 旧机静默 / 新机接管（实际切换时刻 1.501s）
 1.501  garp_emitted               第 1 份，sent_total=1 / quota=1
 1.501  garp_lost_before_switch    首份在到达交换机前丢失（仍占额度）
 3.427  mac_aged                    VMAC->P1 表项年龄超过 aging_s=2.0s，reaper 删除
 3.5008 switch_flood_unknown        dst=VMAC，egress=[p1_old, p2_new]
 3.5009 mac_learned                 VMAC -> P2-新机侧   （泛洪探测的新机应答源 MAC 重新学习）
 3.5009 recovery_detected           seq=#12，recovery_seconds_from_switch=1.9999
 8.3994 drill_completed             演练窗口结束
```

其他核对（均为本次实际执行）：

- `python3 -m py_compile app/*.py scripts/selftest.py scripts/selftest_mgmt.py` → OK；
- 内置控制台 JS 与 vendored Swagger bundle 经 `node --check` 语法通过；
- `docker-compose.yml` 经 PyYAML 解析，服务/端口/构建段正确；`scripts/run_selftest.sh` 经 `bash -n`；
- `GET /docs` → 200，页面引用 `/static/swagger/swagger-ui-bundle.js`（本地资源 `200`，1,806,268 字节）
  与 `swagger-ui.css`（200，205,828 字节）；`GET /` 控制台 → 200（23,046 字节，含管理口面板）；
- 参数非法（切换后无探测点）→ `422` 中文校验错误；未知 drill → `404`；
  `POST /api/drills/{id}/cancel` → 状态转为 `cancelled` 并写 `drill_cancelled`；
- 服务日志（`/tmp/uvicorn_mgmt2.log`）无 traceback；
- 自测过程中服务端顺序承载了多轮演练（HTTP + 进程内各 4 场景 + 取消演练），
  每个演练的 6 个 UDP 端点在结束/取消后均关闭，端口为临时分配，无固定端口冲突。

### 4.1 管理口改址自测（题目要求的三类必测 + 配套核对）

`scripts/selftest_mgmt.py` 对同一服务做 HTTP 自测（也支持 `--inprocess` 直接驱动
`MgmtFabric`），完整原始输出见
[`docs/selftest-mgmt-http-output.txt`](docs/selftest-mgmt-http-output.txt) 与
[`docs/selftest-mgmt-inprocess-output.txt`](docs/selftest-mgmt-inprocess-output.txt)。

**最终一次结果：6 组场景 / 61 条断言，HTTP 与进程内两种模式均通过 61、失败 0。**

| 场景 | 实际做了什么 | 实测结论 |
| --- | --- | --- |
| 0 帧结构+初始身份 | 逐字节解析 ARP Probe（42 字节）并核对两口初始 MAC/IP | ✅ 目的广播、SHA=本口 MAC、SPA=`0.0.0.0`、THA 零、TPA=新地址；两口初始 IPv4/MAC 不同 |
| 1 成功改址 | A 发 3 份 Probe（观察窗 0.6s）无冲突 → 换址 `.11→.21` + 2 份 Announce | ✅ `success=true`；网管查询新地址实收 A 的应答，查询旧地址无应答（只应答新地址） |
| 2 占用拒绝 | A 先启用 `.21`，B 再探测 `.21` | ✅ B 第 1 个观察窗即被拒，`conflict_mac=02:20:00:00:00:01`（A）、`conflict_port_id=mgmt-a`，B 保留 `.12` 且旧地址全程可查 |
| 3a 并行争用 | 两口**同时**对空闲 `.33` 各发 5 份 Probe | ✅ 实收同址 Probe 触发争用裁决：MAC 较小的 A 启用 `.33`，B 拒绝并返回 A 的 MAC；同址仅一口启用 |
| 3b 串行争用 | B 先启用 `.44`，A 后探测同一地址 | ✅ A 被拒并返回 B 的 MAC、保留旧地址；地址归属唯一 |
| 4 网管 ARP 查询 | 对在线/空闲地址发 ARP Request，并在改址前后各查一次 | ✅ 在线地址返回实收 Reply 四元组；空闲地址明确 `answered=false`；改址后新地址可查、旧地址无应答 |
| 5 接口校验 | 跨子网地址/网络地址/非法字符串/未知口/同口并发 | ✅ 前三者 `422`、未知口 `404`、同口第二个并发请求 `409 MgmtBusy` |

另做了一次**探测窗内实时查询**的专项核对：A 以 6 份 ×0.3s 的长探测窗改址时，
在第 1 份 Probe 之后查询旧地址 `.11` 仍实收 A 的应答、查询新地址 `.70` 尚无应答，
换址完成后 `.70` 才可查——证明“等候期间继续应答旧地址、探测窗结束才换址”。
成功/拒绝的结构化响应样本分别存于
[`docs/sample-mgmt-change-success.json`](docs/sample-mgmt-change-success.json) 与
[`docs/sample-mgmt-change-conflict.json`](docs/sample-mgmt-change-conflict.json)。

---

## 5. 目录与接口一览

```
/workspace
├── Dockerfile                 # python:3.12-slim，pip 装 requirements，CMD uvicorn
├── docker-compose.yml         # app 服务，8000:8000，healthcheck
├── requirements.txt           # fastapi==0.115.6 / uvicorn[standard]==0.34.0 / pydantic==2.10.4
├── .dockerignore / .gitignore
├── app/
│   ├── main.py                # FastAPI 路由 + 本地 /docs + 静态挂载 + lifespan 装配管理 VLAN
│   ├── models.py              # DrillConfig / DrillResult / 管理口改址与 ARP 查询模型
│   ├── engine.py              # 换机演练引擎（UDP 隧道、交换机、时间线、度量；含通用 UdpEndpoint）
│   ├── mgmt.py                # 管理 VLAN 引擎（两口改址状态机、ARP Probe/争用裁决、网管 ARP 查询）
│   ├── frames.py              # Ethernet/IPv4/ICMP/ARP 编解码（含 ARP Probe / GARP）
│   ├── dashboard.py           # 根路径控制台 HTML/JS（演练面板 + 管理口改址面板）
│   └── static/swagger/        # 本地化 Swagger UI 资源
├── scripts/
│   ├── selftest.py            # 换机演练 4 场景 52 断言（HTTP / --inprocess）
│   ├── selftest_mgmt.py       # 管理口改址 6 组 61 断言（HTTP / --inprocess）
│   └── run_selftest.sh        # Compose 一键自测（顺序跑两套）
└── docs/
    ├── selftest-http-output.txt           # 换机演练 HTTP 自测完整原始输出（52/52）
    ├── selftest-mgmt-http-output.txt      # 管理口改址 HTTP 自测完整原始输出（61/61）
    ├── selftest-mgmt-inprocess-output.txt # 管理口改址进程内自测原始输出（61/61）
    ├── sample-aging-result.json           # 换机场景③完整结构化结果样本
    ├── sample-mgmt-change-success.json    # 管理口成功改址响应样本
    └── sample-mgmt-change-conflict.json   # 管理口占用拒绝响应样本（含对方 MAC）
```

主要接口：

- `GET /health` — 健康检查；
- `GET /docs` — Swagger UI（设参入口）；`GET /openapi.json` — OpenAPI 3.1 描述；
- `GET /` — 可视化控制台；
- `GET /api/config/defaults` — 默认演练参数；
- `POST /api/drills` — 创建并后台运行演练（201，返回 `drill_id`）；
- `GET /api/drills` — 实例列表；
- `GET /api/drills/{id}` — 完整 `DrillResult`：恢复指标、计数、`mac_table`、`events`、`probes`；
- `POST /api/drills/{id}/cancel` — 取消运行中的演练。

管理口改址接口（tag=`mgmt`）：

- `GET /api/mgmt/ports` — 两个样例管理口的 MAC、当前/初始 IPv4 与探测状态；
- `POST /api/mgmt/ports/{port_id}/change-address` — **改址入口**：实发 ARP Probe 探测，
  成功返回新地址与 Probe/Announce 计数；冲突返回 `success=false` 与 `conflict_mac`（对方 MAC）；
  同口并发返回 `409`，非法地址 `422`，未知口 `404`；
- `POST /api/mgmt/arp-query` — 样例网管主机发 ARP 查询，返回**实收应答**逐字段解析或超时无应答；
- `GET /api/mgmt/events` — 管理 VLAN 逐帧事件流（探测/冲突/争用/防御/换址/查询）；
- `POST /api/mgmt/reset` — 两口恢复初始 IPv4（MAC 不变）。

`MgmtChangeResult` 关键字段：`success`、`old_ip`、`requested_ip`、`current_ip`、
`conflict_mac`/`conflict_port_id`/`conflict_reason`、`probes_sent`、`probe_window_s`、
`announces_sent` 与中文 `message`。

`DrillResult` 关键字段：`recovered`、`message`、`recovery_seconds_from_switch`、
`recovery_seconds_from_first_probe`、`recovery_probe_seq`、`first_reply_at_s`、
`switch_actual_at_s`、`lost_probes_before_recovery`、`probes_unanswered_after_switch`、
`probes_after_switch`、`garp_sent`/`garp_delivered`/`garp_lost`/`garp_quota`，
以及每条探测的 `switch_path` 与每条事件的时间戳/级别/详情，可逐条审计。

---

## 6. 待补项与已知边界

1. **Docker Compose 未在本沙箱实跑**：环境无 Docker、无 root、user namespace 被禁。
   已用相同 uvicorn 命令与相同依赖版本完成等价实跑验证；待有 Docker 的环境执行
   `docker compose up --build` 与 `./scripts/run_selftest.sh` 做最终容器内验收
   （脚本已会在容器内顺序调用 `scripts/selftest.py` 与 `scripts/selftest_mgmt.py`）。
2. **模型是逻辑仿真而非真实网络**：帧经本机 UDP 隧道传递，无真实网卡/线缆、无链路时延抖动、
   无重复/乱序/随机丢包；目前只确定性模拟“首份 GARP 丢失”一种丢包。RTT 亚毫秒不代表现网。
   可扩展 `frame_delay_ms`、随机丢包/乱序与多链路拓扑。
3. **切换不触发端口 down 清表/TCN**：本演练刻意让旧表项保留至 GARP 迁移或老化，以观测老化恢复；
   真实交换机在端口 down 或收到拓扑变更通知时可能立即刷除 MAC 表，实测现网时需把这一行为纳入假设。
4. **协议为合成帧**：探测使用手工构造的标准 Ethernet/IPv4/ICMP 字节与自定义 `GVPN` 载荷，
   不是系统 `ping`；ARP 仅实现改址/查询所需的 Probe、Announce、请求/应答子集，
   未实现完整 ARP 队列、重传退避与 IPv6 DAD。
5. **管理口争用裁决为确定性建模**：真实 RFC 5227 设备在探测窗收到同址 Probe 后会各自
   随机退避重试，结果不确定；本演练只有两口样例设备，为让“同一地址最多一口启用”可重复
   自测，并行争用采用 MAC 字典序裁决（小者胜、大者拒绝并回报对方 MAC）。串行占用判定
   （收到以新地址为 SPA 的 ARP 帧即拒绝）与协议一致，不依赖该裁决。管理 VLAN 仅两个管理口
   加一个样例主机，未模拟第三方外部占用者；新地址限定在 `192.168.20.0/24`。
6. **运维面较简**：结果存于单进程内存（重启丢失）、无鉴权/多用户、无 WebSocket 实时推送
   （控制台用轮询）、未提供 pcap 导出；多演练并发因临时 UDP 端口互不冲突，
   但注册表与任务仍在同一事件循环内。管理 VLAN 的 UDP 端点随进程生命周期常驻（与演练的
   临时端点不同），复位接口只还原 IPv4 不关闭端点。
7. **浏览器渲染未人工点击验证**：Swagger UI 资源已本地化且 JS 通过语法解析、资源路由返回 200，
   但未在真实浏览器中执行渲染；建议首次在目标环境打开 `/docs` 与 `/` 做一次人工确认。
8. **测试资产**：当前验收以 `scripts/selftest.py`（52 断言）与 `scripts/selftest_mgmt.py`
   （61 断言）的端到端断言为准，均已是可重复的回归脚本；尚未补充 `pytest` 单元测试与 CI
   工作流；后续可把 `--inprocess` 接入 CI 并增加帧校验和、老化边界等纯单元用例。

---

## 7. 复现实验的最短路径

```bash
# 有 Docker：
docker compose up --build -d
./scripts/run_selftest.sh          # 期望末尾：换机 52 条 + 管理口 61 条断言全部通过，自测结果 ✅

# 无 Docker（本仓库已验证）：
pip install -r requirements.txt
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
python3 scripts/selftest.py            # 期望：4 场景 52/52 PASS
python3 scripts/selftest_mgmt.py       # 期望：6 组 61/61 PASS
```

人工演示建议顺序：根页面预设 ① → 观察 `mac_moved` 与 0.3s 恢复；预设 ② → 观察
`garp_lost_before_switch`、#6 丢失与 0.7s 恢复；预设 ③ → 观察 `mac_aged → flood_unknown →
mac_learned(p2) → recovery` 的约 2s 老化恢复；预设 ④ → 观察“尚未恢复”。

管理口改址演示顺序（根页面底部“管理口改址”面板或 `/docs` 的 `mgmt` 标签）：
①`GET /api/mgmt/ports` 看两口初始 `.11/.12` → ②A 改址 `.21`，观察 3 份 `mgmt_arp_probe_sent`
（SPA=0.0.0.0）与 `mgmt_address_committed` → ③网管 ARP 查询 `.21` 有应答、`.11` 无应答 →
④B 抢占 `.21` 被拒并显示 A 的 MAC → ⑤点“两口并行争用同一地址”，观察
`mgmt_contention_probe` 裁决：A 启用、B 拒绝 → ⑥`/api/mgmt/reset` 复原。
