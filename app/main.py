"""FastAPI 应用：虚拟网关换机断时长演练台。

启动（容器内）::

    uvicorn app.main:app --host 0.0.0.0 --port 8000

启动后：

* http://localhost:8000/docs  —— Swagger，可直接设置探测/切换时刻、老化时间、
  无偿 ARP 上限、首份丢失开关并发起演练；
* http://localhost:8000/     —— 内置控制台（同构表单 + 实时事件/计数）；
* http://localhost:8000/api/drills/{id} —— 轮询完整结果与事件流。
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .dashboard import INDEX_HTML
from .engine import DrillEngine
from .mgmt import MgmtBusy, MgmtFabric
from .models import (
    DrillAccepted,
    DrillConfig,
    DrillResult,
    MgmtArpQueryRequest,
    MgmtArpQueryResult,
    MgmtChangeRequest,
    MgmtChangeResult,
    MgmtEventOut,
    MgmtPortOut,
    MgmtResetResult,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

API_DESCRIPTION = """
## 单 VLAN 虚拟网关换机断时长演练

本机用 **UDP 数据报承载完整样例以太网帧**，模拟：

* 探测主机 → 交换机 P0；旧/新两台路由器分别接交换机 P1/P2；
* 旧机与新机**共用虚拟 MAC** `02:00:00:00:00:01` 与虚拟 IP `192.168.10.1`；
* 演练开始时旧机已在线，交换机通过旧机基线无偿 ARP **真实学到 `VMAC → P1`**；
* 到达 `switch_at_s` 时旧机停止转发、新机接管；
* 交换机只按**实收帧源 MAC** 学习；未知单播（表项缺失/老化）向其余端口**泛洪**；
* 新机在 `garp_max` 额度内补发无偿 ARP；`lose_first_garp=true` 时首份通告
  在到达交换机前被丢弃，**丢失也占额度**；
* 恢复时长只以**切换后发出的探测**为准，按主机收到的**首个匹配应答**计算
  （`recovery_seconds_from_switch = 首个应答时刻 - 实际切换时刻`）；
* 演练结束仍无应答则 `recovered=false`，结论为“**尚未恢复**”。

## 管理口改址（tag: mgmt）

同一管理 VLAN（`192.168.20.0/24`）内设两个样例管理口，初始 IPv4/MAC 各不相同：

* `POST /api/mgmt/ports/{port_id}/change-address`：选一口填新地址，该口经本机 UDP
  **实发 RFC 5227 ARP Probe**（SPA=0.0.0.0、TPA=新地址、以太网广播）；
* 探测窗内继续应答**旧地址**；收到其他口以新地址为**发送方 IPv4** 的 ARP 帧即拒绝
  改址并返回对方 `conflict_mac`，本口保留旧地址；
* 探测窗无冲突才原子换址并发 ARP Announce，之后**只应答新地址**；
* 两口并行争用同一地址时，把实收同址 Probe 判为争用（MAC 字典序裁决），
  保证同一地址最多一口启用；
* `POST /api/mgmt/arp-query` 让样例网管主机发 ARP 查询，接口返回**实收应答**；
* `GET /api/mgmt/events` 审计逐帧事件，`POST /api/mgmt/reset` 恢复初始地址。

### 使用方式

1. 在 `/docs` 打开 `POST /api/drills`，填写参数（或用默认值）后 **Execute**；
2. 复制返回的 `drill_id`，轮询 `GET /api/drills/{drill_id}`（或打开根页面看实时面板）；
3. 结果中包含恢复耗时、恢复探测序号、恢复前丢失探测数、GARP 实发/到达/丢失数，
   以及完整事件流与每条探测的交换机路径，可逐项核对。

自测脚本：`scripts/selftest.py`（覆盖正常换机、首份通告丢失、额度用尽后老化、始终无应答）
与 `scripts/selftest_mgmt.py`（覆盖成功改址、占用拒绝、两口并行/串行争用、ARP 查询、接口校验）。
"""

@asynccontextmanager
async def lifespan(_app: FastAPI):
    # 管理 VLAN 在进程启动时建立自己的一组本机 UDP 端点，关闭时一并回收
    fabric = MgmtFabric()
    await fabric.start()
    _app.state.mgmt_fabric = fabric
    MGMT_FABRIC["fabric"] = fabric
    try:
        yield
    finally:
        await fabric.close()
        MGMT_FABRIC.clear()


app = FastAPI(
    title="虚拟网关换机断时长演练台",
    version=__version__,
    description=API_DESCRIPTION,
    terms_of_service="本地演练工具，仅使用 127.0.0.1 UDP 与合成以太网帧，不接触真实网络设备。",
    # /docs 改为本地托管 Swagger UI 资源（app/static/swagger），离线环境也可打开
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# 内存注册表：演练实例随进程存活；单次演练结束后 UDP 端点即关闭
DRILLS: dict[str, DrillEngine] = {}
# 管理 VLAN 单例（lifespan 启动后填充）
MGMT_FABRIC: dict[str, MgmtFabric] = {}


def get_mgmt_fabric() -> MgmtFabric:
    fabric = MGMT_FABRIC.get("fabric")
    if fabric is None:  # 极端情况下 lifespan 未跑（如测试直接挂载 app）
        raise HTTPException(status_code=503, detail="管理 VLAN 尚未启动，请稍候重试")
    return fabric


@app.get("/docs", include_in_schema=False)
def custom_swagger_ui() -> HTMLResponse:
    return get_swagger_ui_html(
        openapi_url="/openapi.json",
        title="虚拟网关换机断时长演练台 · /docs",
        swagger_js_url="/static/swagger/swagger-ui-bundle.js",
        swagger_css_url="/static/swagger/swagger-ui.css",
        swagger_favicon_url="/static/swagger/favicon-32x32.png",
    )


@app.get("/health", tags=["meta"], summary="健康检查")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "vgw-switch-drill", "version": __version__}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def console_page() -> HTMLResponse:
    return HTMLResponse(INDEX_HTML)


@app.get(
    "/api/config/defaults",
    response_model=DrillConfig,
    tags=["config"],
    summary="获取默认演练参数（与 /docs 表单默认值一致）",
)
def default_config() -> DrillConfig:
    return DrillConfig()


@app.post(
    "/api/drills",
    response_model=DrillAccepted,
    tags=["drill"],
    summary="发起一次换机演练（参数在请求体中设置）",
    status_code=201,
)
async def create_drill(cfg: DrillConfig) -> DrillAccepted:
    """创建并后台运行一次演练；立即返回 drill_id，用 GET 轮询结果。"""
    engine = DrillEngine(cfg)
    DRILLS[engine.drill_id] = engine
    engine.run_task = asyncio.create_task(engine.run())
    return DrillAccepted(
        drill_id=engine.drill_id,
        status=engine.status,
        result_url=f"/api/drills/{engine.drill_id}",
    )


@app.get(
    "/api/drills",
    tags=["drill"],
    summary="列出本进程内的演练实例",
)
def list_drills() -> list[dict[str, object]]:
    return [
        {
            "drill_id": engine.drill_id,
            "status": engine.status,
            "recovered": engine.recovered,
            "message": engine._build_message(),
            "created_at": engine.created_at,
            "switch_at_s": engine.cfg.switch_at_s,
            "aging_s": engine.cfg.aging_s,
            "garp_max": engine.cfg.garp_max,
            "lose_first_garp": engine.cfg.lose_first_garp,
        }
        for engine in sorted(DRILLS.values(), key=lambda e: e.created_at, reverse=True)
    ]


@app.get(
    "/api/drills/{drill_id}",
    response_model=DrillResult,
    tags=["drill"],
    summary="查询演练结果、计数与完整事件流",
)
def get_drill(drill_id: str) -> DrillResult:
    engine = DRILLS.get(drill_id)
    if engine is None:
        raise HTTPException(status_code=404, detail=f"未知演练 ID: {drill_id}")
    return engine.to_result()


@app.post(
    "/api/drills/{drill_id}/cancel",
    tags=["drill"],
    summary="取消正在运行的演练",
)
async def cancel_drill(drill_id: str) -> dict[str, object]:
    engine = DRILLS.get(drill_id)
    if engine is None:
        raise HTTPException(status_code=404, detail=f"未知演练 ID: {drill_id}")
    engine.request_cancel()
    return {"drill_id": drill_id, "cancel_requested": True, "status": engine.status}


# --------------------------------------------------------------------------- #
# 管理口改址（同一管理 VLAN 内两个样例管理口，ARP Probe/Announce 走本机 UDP）
# --------------------------------------------------------------------------- #
@app.get(
    "/api/mgmt/ports",
    response_model=list[MgmtPortOut],
    tags=["mgmt"],
    summary="列出两个样例管理口及其当前 IPv4/MAC/探测状态",
)
def mgmt_ports() -> list[MgmtPortOut]:
    return get_mgmt_fabric().snapshot()


@app.post(
    "/api/mgmt/ports/{port_id}/change-address",
    response_model=MgmtChangeResult,
    tags=["mgmt"],
    summary="管理口改址：先实发 ARP Probe 探测，无冲突才换址（有冲突返回对方 MAC）",
)
async def mgmt_change_address(port_id: str, req: MgmtChangeRequest) -> MgmtChangeResult:
    fabric = get_mgmt_fabric()
    try:
        port = fabric.get_port(port_id)
    except KeyError:
        raise HTTPException(
            status_code=404,
            detail=f"未知管理口 ID: {port_id}；可选：{', '.join(fabric.ports)}",
        )
    try:
        return await fabric.change_address(port.port_id, req)
    except MgmtBusy as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post(
    "/api/mgmt/arp-query",
    response_model=MgmtArpQueryResult,
    tags=["mgmt"],
    summary="样例网管主机发 ARP 查询，接口返回实收应答（供网管核对当前地址）",
)
async def mgmt_arp_query(req: MgmtArpQueryRequest) -> MgmtArpQueryResult:
    return await get_mgmt_fabric().nms_arp_query(req.target_ip, req.timeout_s)


@app.get(
    "/api/mgmt/events",
    response_model=list[MgmtEventOut],
    tags=["mgmt"],
    summary="管理 VLAN 事件流（探测/冲突/争用/换址/查询逐帧可审计）",
)
def mgmt_events() -> list[MgmtEventOut]:
    return get_mgmt_fabric().event_out()


@app.post(
    "/api/mgmt/reset",
    response_model=MgmtResetResult,
    tags=["mgmt"],
    summary="两个管理口恢复初始 IPv4（MAC 不变），用于重复自测/演示",
)
async def mgmt_reset() -> MgmtResetResult:
    fabric = get_mgmt_fabric()
    try:
        return await fabric.reset()
    except MgmtBusy as exc:
        raise HTTPException(status_code=409, detail=str(exc))
