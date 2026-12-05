"""FastAPI 请求/响应数据模型。

``DrillConfig`` 的字段就是 Swagger（/docs）中 "Try it out" 可设置的演练参数。
四个题目点名的参数为：

* ``probe_start_s`` / ``probe_interval_s`` / ``probe_stop_s`` —— 探测时刻；
* ``switch_at_s`` —— 虚拟网关换机（旧机→新机）时刻；
* ``aging_s`` —— 交换机 MAC 表项老化时间；
* ``garp_max`` —— 新机无偿 ARP 通告发包上限（丢失也占额度）。
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator


class DrillConfig(BaseModel):
    # ---- 探测节奏（相对演练启动 t=0 的秒数，真实墙钟驱动） ----
    probe_start_s: float = Field(
        default=0.3, gt=0, le=300,
        title="探测开始时刻(秒)",
        description="探测客户端开始发送 ICMP 样例帧的时刻，相对演练启动 t=0。",
        json_schema_extra={"example": 0.3},
    )
    probe_interval_s: float = Field(
        default=0.4, gt=0, le=60,
        title="探测间隔(秒)",
        description="相邻两次探测帧的发送间隔。",
        json_schema_extra={"example": 0.4},
    )
    probe_stop_s: float = Field(
        default=12.0, gt=0, le=600,
        title="探测停止时刻(秒)",
        description="在该时刻（含）之前按固定网格发送探测；演练在其后再留 1 秒收包宽限。",
        json_schema_extra={"example": 12.0},
    )

    # ---- 换机时刻 ----
    switch_at_s: float = Field(
        default=4.0, ge=0, le=600,
        title="切换时刻(秒)",
        description="旧路由器停止转发、新路由器接管虚拟 MAC/IP 的时刻。"
                    "恢复时长以该时刻（实际执行时刻）为起点计量；"
                    "只有该时刻之后发出的探测计入恢复判定。",
        json_schema_extra={"example": 4.0},
    )

    # ---- 交换机老化 ----
    aging_s: float = Field(
        default=5.0, gt=0, le=300,
        title="MAC表项老化时间(秒)",
        description="交换机 MAC 学习表项在多少秒内未被源 MAC 帧刷新即老化删除。"
                    "表项存在但指向已静默旧机端口时，单播仍只会送往旧端口；"
                    "老化后未知单播才会泛洪到新机。",
        json_schema_extra={"example": 5.0},
    )

    # ---- 无偿 ARP 额度与丢失模拟 ----
    garp_max: int = Field(
        default=3, ge=0, le=20,
        title="无偿ARP发包上限(份)",
        description="新机在切换后最多实际发出的无偿 ARP 通告份数（额度）。"
                    "被模拟链路丢弃的通告同样计入实发数并占用额度。0 表示不发通告。",
        json_schema_extra={"example": 3},
    )
    garp_interval_s: float = Field(
        default=0.5, gt=0, le=30,
        title="无偿ARP间隔(秒)",
        description="相邻两份无偿 ARP 通告之间的间隔。",
        json_schema_extra={"example": 0.5},
    )
    garp_start_offset_s: float = Field(
        default=0.0, ge=0, le=30,
        title="首份通告延迟(秒)",
        description="切换时刻之后延迟多久发出第一份无偿 ARP，默认 0（切换即发）。",
        json_schema_extra={"example": 0.0},
    )
    lose_first_garp: bool = Field(
        default=False,
        title="模拟首份通告丢失",
        description="为 true 时，新机发出的第一份无偿 ARP 在到达交换机之前被丢弃；"
                    "该份仍计入 garp_sent 实发数与 garp_lost 丢失数，并消耗一个额度。",
        json_schema_extra={"example": False},
    )

    @model_validator(mode="after")
    def _validate_schedule(self) -> "DrillConfig":
        if self.probe_stop_s < self.probe_start_s:
            raise ValueError("probe_stop_s 必须不早于 probe_start_s")
        # 计算探测网格，保证切换之后至少有一个探测点（否则无法按题意测量）
        t = self.probe_start_s
        has_post_switch_probe = False
        while t <= self.probe_stop_s + 1e-9:
            if t >= self.switch_at_s - 1e-9:
                has_post_switch_probe = True
            t += self.probe_interval_s
        if not has_post_switch_probe:
            raise ValueError(
                "切换时刻之后必须至少安排一个探测点：请增大 probe_stop_s、"
                "减小 switch_at_s 或减小 probe_interval_s"
            )
        return self


class DrillAccepted(BaseModel):
    drill_id: str = Field(description="演练实例 ID，用于轮询结果")
    status: str = Field(description="初始状态，通常为 running")
    result_url: str = Field(description="结果与事件日志的查询路径")
    docs_url: str = "/docs"


class ProbeRecordOut(BaseModel):
    seq: int
    sent_at_s: float = Field(description="发送时刻（相对演练启动，秒）")
    post_switch: bool = Field(description="是否为切换后发出的探测（恢复判定口径）")
    switch_path: Optional[str] = Field(
        default=None,
        description="交换机转发决策，如 forward:p1_old / flood_unknown_unicast / flood_broadcast",
    )
    reply_at_s: Optional[float] = Field(default=None, description="主机收到匹配应答的时刻（秒）")
    answered: bool


class EventOut(BaseModel):
    t_s: float
    level: str
    event: str
    detail: dict[str, Any] = Field(default_factory=dict)


class MacEntryOut(BaseModel):
    mac: str
    port_id: str
    port_label: str
    age_s: float
    learn_count: int


class DrillResult(BaseModel):
    drill_id: str
    status: str = Field(description="running / completed / failed / cancelled")
    config: DrillConfig
    created_at: str
    finished_at: Optional[str] = None
    elapsed_s: Optional[float] = None

    # ---- 恢复度量（核心结论） ----
    recovered: bool = Field(description="切换后是否收到首个实收应答")
    message: str
    switch_actual_at_s: Optional[float] = Field(default=None, description="切换实际执行时刻")
    first_post_switch_probe_at_s: Optional[float]
    first_reply_at_s: Optional[float] = Field(description="首个实收应答到达主机的时刻")
    recovery_probe_seq: Optional[int]
    recovery_seconds_from_switch: Optional[float] = Field(
        default=None,
        description="恢复时长 = 首个实收应答时刻 - 切换实际时刻；始终无应答为 null（尚未恢复）",
    )
    recovery_seconds_from_first_probe: Optional[float] = Field(
        default=None, description="参考口径：首个应答时刻 - 切换后首条探测发送时刻"
    )

    # ---- 丢失/实发计数 ----
    probes_total: int
    probes_after_switch: int
    probes_answered_after_switch: int
    lost_probes_before_recovery: int = Field(
        description="恢复瞬间之前，切换后已发但未收到应答的探测数；未恢复时等于全部未应答探测数"
    )
    probes_unanswered_after_switch: int = Field(
        description="演练结束时切换后仍无匹配应答的探测总数"
    )
    garp_quota: int
    garp_sent: int = Field(description="新机无偿 ARP 实际发出份数（含在链路中丢失的）")
    garp_delivered: int = Field(description="实际到达交换机并被学习处理的份数")
    garp_lost: int = Field(description="模拟在到达交换机前丢失的份数")

    # ---- 可核对明细 ----
    mac_table: list[MacEntryOut] = Field(default_factory=list)
    events: list[EventOut] = Field(default_factory=list)
    probes: list[ProbeRecordOut] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# 管理口改址（RFC 5227 风格 ARP Probe/Announce，经本机 UDP 实发以太网帧）
# --------------------------------------------------------------------------- #
MGMT_SUBNET = ipaddress.ip_network("192.168.20.0/24")


class MgmtChangeRequest(BaseModel):
    new_ip: str = Field(
        title="拟改的新 IPv4 地址",
        description="管理口拟启用的新地址，必须在管理 VLAN 子网 192.168.20.0/24 内"
                    "且不是网络地址/广播地址。改址前先按 RFC 5227 发送 ARP Probe 探测。",
        json_schema_extra={"example": "192.168.20.21"},
    )
    probe_count: int = Field(
        default=3, ge=1, le=10,
        title="ARP Probe 份数",
        description="探测窗内发出的 ARP Probe 数量；每发出一份后等候 probe_interval_s 观察冲突。",
        json_schema_extra={"example": 3},
    )
    probe_interval_s: float = Field(
        default=0.2, gt=0, le=2.0,
        title="探测间隔/观察窗(秒)",
        description="相邻 Probe 的间隔，也是每份 Probe 之后的冲突观察窗；"
                    "窗口内收到以新地址为发送方 IPv4 的 ARP 帧即判定冲突并拒绝改址。",
        json_schema_extra={"example": 0.2},
    )
    announce_count: int = Field(
        default=2, ge=1, le=5,
        title="改址成功后的无偿 ARP 通告份数",
        description="探测窗无冲突、正式换址后发出的 ARP Announce（SPA=TPA=新地址）份数。",
        json_schema_extra={"example": 2},
    )

    @model_validator(mode="after")
    def _validate_new_ip(self) -> "MgmtChangeRequest":
        try:
            addr = ipaddress.ip_address(self.new_ip)
        except ValueError as exc:
            raise ValueError(f"非法 IPv4 地址: {self.new_ip!r}") from exc
        if addr.version != 4:
            raise ValueError("管理口只支持 IPv4 地址")
        if addr not in MGMT_SUBNET or addr in (MGMT_SUBNET.network_address, MGMT_SUBNET.broadcast_address):
            raise ValueError(
                f"新地址 {self.new_ip} 必须是管理 VLAN 子网 {MGMT_SUBNET} 内的可用主机地址"
            )
        return self


class MgmtPortOut(BaseModel):
    port_id: str = Field(description="管理口 ID（改址入口选择用），如 mgmt-a / mgmt-b")
    label: str = Field(description="中文标签")
    mac: str = Field(description="该口固定的样例 MAC（两口不同，改址不变）")
    current_ip: str = Field(description="当前应答的 IPv4 地址；改址成功后为新地址，失败保留旧地址")
    initial_ip: str = Field(description="初始 IPv4 地址")
    state: str = Field(description="idle=空闲；probing=正在探测改址（期间继续应答旧地址）")
    last_change_at: Optional[str] = Field(
        default=None, description="最近一次成功换址的 UTC 时间戳；从未成功为 null"
    )
    last_change_from: Optional[str] = Field(default=None, description="最近一次换址前的旧地址")


class MgmtChangeResult(BaseModel):
    port_id: str
    success: bool = Field(description="true=探测窗无冲突已换址；false=检测到冲突，保留旧地址")
    old_ip: str = Field(description="发起改址时该口的地址（失败后仍为当前地址）")
    requested_ip: str
    current_ip: str = Field(description="处理结束后该口实际地址")
    state: str
    conflict_mac: Optional[str] = Field(
        default=None,
        description="拒绝原因对应的对方 MAC：收到以新地址为发送方 IPv4 的 ARP 帧时为对方发送方 MAC；"
                    "两口并行争用同一新地址时为竞争口 MAC。成功时为 null。",
    )
    conflict_port_id: Optional[str] = Field(
        default=None, description="冲突方可识别为样例管理口时的端口 ID，否则 null"
    )
    conflict_reason: Optional[str] = Field(default=None, description="冲突的中文说明")
    probes_sent: int = Field(description="实际发出的 ARP Probe 份数")
    probe_window_s: float = Field(description="实际经过的探测观察窗总时长（秒）")
    announces_sent: int = Field(description="换址成功后实际发出的 ARP Announce 份数")
    event_log_url: str = Field(default="/api/mgmt/events", description="管理 VLAN 事件流查询路径")
    message: str


class MgmtArpQueryRequest(BaseModel):
    target_ip: str = Field(
        title="要查询的 IPv4 地址",
        description="样例主机在管理 VLAN 内广播 ARP Request 查询该地址，接口返回实收应答。",
        json_schema_extra={"example": "192.168.20.11"},
    )
    timeout_s: float = Field(
        default=1.0, gt=0, le=5.0,
        title="等待应答超时(秒)",
        json_schema_extra={"example": 1.0},
    )

    @model_validator(mode="after")
    def _validate_target(self) -> "MgmtArpQueryRequest":
        try:
            addr = ipaddress.ip_address(self.target_ip)
        except ValueError as exc:
            raise ValueError(f"非法 IPv4 地址: {self.target_ip!r}") from exc
        if addr.version != 4:
            raise ValueError("只支持 IPv4 查询")
        return self


class MgmtArpReplyOut(BaseModel):
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str
    opcode: int = Field(description="ARP 操作码，应答固定为 2")


class MgmtArpQueryResult(BaseModel):
    target_ip: str
    answered: bool = Field(description="超时前是否实收到匹配的 ARP Reply")
    reply: Optional[MgmtArpReplyOut] = Field(
        default=None, description="实收应答逐字段解析；无应答为 null"
    )
    reply_count: int = Field(description="观察窗内实收的匹配应答总数")
    elapsed_s: float
    message: str


class MgmtEventOut(BaseModel):
    t_s: float = Field(description="相对管理 VLAN 建立时刻的秒数")
    level: str
    event: str
    detail: dict[str, Any] = Field(default_factory=dict)


class MgmtResetResult(BaseModel):
    reset: bool
    ports: list[MgmtPortOut]
    message: str
