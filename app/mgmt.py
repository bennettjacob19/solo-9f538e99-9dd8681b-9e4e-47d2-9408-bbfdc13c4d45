"""管理 VLAN：两个样例管理口的改址（ARP Probe/Announce）演练引擎。

与换机演练共用同一套“本机 UDP 数据报承载完整以太网帧”的隧道约定，
但拓扑、身份与状态机独立：

    样例网管主机 NMS (02:20:00:00:00:fe, 192.168.20.254)
        │  UDP 隧道（载荷为完整 Ethernet II 帧字节）
        ▼
    管理交换机 MSW  端口 PH(nms) / PA(mgmt-a) / PB(mgmt-b)，各一个临时 UDP 端点
        │                    │                        │
        ▼                    ▼                        ▼
      网管主机          管理口 mgmt-a             管理口 mgmt-b
                  MAC 02:20:00:00:00:01      MAC 02:20:00:00:00:02
                  初始 IP 192.168.20.11      初始 IP 192.168.20.12

改址流程（每个管理口一把异步锁，同一口串行，两口之间可并行）：

1. 由该口通过本机 UDP **实发**承载 RFC 5227 ARP Probe 的以太网帧
   （SPA=0.0.0.0、SHA=本口 MAC、TPA=拟用新地址、以太网目的广播）；
2. 探测窗内继续应答**旧地址**的 ARP 请求；若收到**其他口**以新地址为
   发送方 IPv4（SPA）的 ARP 帧（现网占用者的通告/应答），立即拒绝改址，
   结果返回对方发送方 MAC，旧地址保持不变；
3. 两口并行争用同一新地址时，各自都会收到对方的同址 Probe；按
   RFC 5227 “收到同址 Probe 即视为冲突”的要求，以 MAC 字典序做确定性
   裁决：MAC 较小者继续探测并最终启用，另一口把实收 Probe 判为争用、
   拒绝并返回竞争口 MAC——同一地址最终最多一口启用；
4. 探测窗结束仍无冲突才原子换址，随后发 ARP Announce（无偿 ARP，
   SPA=TPA=新地址）；换址后只应答新地址；任何失败都保留旧地址。
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from . import frames as F
from .engine import UdpEndpoint
from .models import (
    MgmtArpQueryResult,
    MgmtArpReplyOut,
    MgmtChangeRequest,
    MgmtChangeResult,
    MgmtEventOut,
    MgmtPortOut,
    MgmtResetResult,
)

# ---- 管理 VLAN 固定身份 ----
MGMT_VLAN_NAME = "mgmt-vlan20"
MGMT_A_MAC = "02:20:00:00:00:01"
MGMT_A_IP = "192.168.20.11"
MGMT_B_MAC = "02:20:00:00:00:02"
MGMT_B_IP = "192.168.20.12"
NMS_MAC = "02:20:00:00:00:fe"
NMS_IP = "192.168.20.254"

P_NMS = "ph_nms"
P_MGMT_A = "pa_mgmt_a"
P_MGMT_B = "pb_mgmt_b"
SWITCH_PORTS = (P_NMS, P_MGMT_A, P_MGMT_B)
PORT_LABEL = {
    P_NMS: "PH-网管主机侧",
    P_MGMT_A: "PA-管理口A侧",
    P_MGMT_B: "PB-管理口B侧",
}

# 管理口初始身份表（端口 ID -> (标签, MAC, 初始 IP)）
PORT_IDENTITY: dict[str, tuple[str, str, str]] = {
    "mgmt-a": ("管理口 A", MGMT_A_MAC, MGMT_A_IP),
    "mgmt-b": ("管理口 B", MGMT_B_MAC, MGMT_B_IP),
}
# 管理口设备 -> 其交换机侧端口
PORT_TO_SWITCH = {
    "mgmt-a": P_MGMT_A,
    "mgmt-b": P_MGMT_B,
}
SWITCH_TO_PORT = {v: k for k, v in PORT_TO_SWITCH.items()}


class MgmtConflict(Exception):
    """探测窗内检测到地址冲突/争用；携带对方 MAC 与可识别的对方端口。"""

    def __init__(self, reason: str, conflict_mac: str,
                 conflict_port_id: Optional[str] = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.conflict_mac = conflict_mac
        self.conflict_port_id = conflict_port_id


class MgmtBusy(Exception):
    """该管理口已有改址流程在进行。"""


@dataclass
class MgmtPort:
    port_id: str
    label: str
    mac: str
    initial_ip: str
    current_ip: str
    sw_port: str
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    # 探测期状态：目标地址字节 + 探测开始 monotonic；None 表示空闲
    probing_target: Optional[bytes] = None
    probing_since_mono: Optional[float] = None
    # 探测窗内由收帧回调写入的冲突（争用/占用）；每次改址开始时清空
    conflict: Optional["MgmtConflict"] = None
    last_change_at: Optional[str] = None
    last_change_from: Optional[str] = None

    @property
    def mac_bytes(self) -> bytes:
        return F.str_mac(self.mac)

    @property
    def state(self) -> str:
        return "probing" if self.probing_target is not None else "idle"

    def to_out(self) -> MgmtPortOut:
        return MgmtPortOut(
            port_id=self.port_id,
            label=self.label,
            mac=self.mac,
            current_ip=self.current_ip,
            initial_ip=self.initial_ip,
            state=self.state,
            last_change_at=self.last_change_at,
            last_change_from=self.last_change_from,
        )


class MgmtFabric:
    """管理 VLAN 的 UDP 隧道、迷你交换机、两口状态机与样例网管主机。"""

    def __init__(self) -> None:
        self.t0_mono = time.monotonic()
        self.created_at = datetime.now(timezone.utc).isoformat()
        self.events: list[dict[str, Any]] = []

        self.ports: dict[str, MgmtPort] = {
            pid: MgmtPort(
                port_id=pid,
                label=label,
                mac=mac,
                initial_ip=ip,
                current_ip=ip,
                sw_port=PORT_TO_SWITCH[pid],
            )
            for pid, (label, mac, ip) in PORT_IDENTITY.items()
        }

        self._endpoints: list[UdpEndpoint] = []
        self.nms_ep: Optional[UdpEndpoint] = None
        self.port_eps: dict[str, UdpEndpoint] = {}
        self.sw_ports: dict[str, UdpEndpoint] = {}
        # 迷你交换机 MAC 学习表：MAC 字节 -> 入端口（端口 MAC 固定，不做老化）
        self.mac_table: dict[bytes, str] = {}
        self._closing = False
        # 样例网管主机当前 ARP 查询的实收应答回调
        self._nms_reply_cb: Any = None

    # ------------------------------------------------------------------ #
    # 事件与工具
    # ------------------------------------------------------------------ #
    def rel_t(self, mono: Optional[float] = None) -> float:
        return (mono if mono is not None else time.monotonic()) - self.t0_mono

    def log(self, event: str, level: str = "info", **detail: Any) -> dict[str, Any]:
        entry = {
            "t_s": round(self.rel_t(), 4),
            "level": level,
            "event": event,
            "detail": detail,
        }
        self.events.append(entry)
        if len(self.events) > 2000:
            del self.events[: len(self.events) - 2000]
        return entry

    def get_port(self, port_id: str) -> MgmtPort:
        port = self.ports.get(port_id)
        if port is None:
            raise KeyError(port_id)
        return port

    # ------------------------------------------------------------------ #
    # 生命周期：UDP 端点
    # ------------------------------------------------------------------ #
    async def start(self) -> None:
        loop = asyncio.get_running_loop()

        self.nms_ep = UdpEndpoint("nms", self._on_nms_datagram)
        self.port_eps = {
            pid: UdpEndpoint(f"port-{pid}", lambda data, addr, p=pid: self._on_port_datagram(p, data))
            for pid in self.ports
        }
        self.sw_ports = {
            p: UdpEndpoint(f"mgmt-switch-{p}", lambda data, addr, port=p: self._on_switch_datagram(port, data))
            for p in SWITCH_PORTS
        }
        for ep in [self.nms_ep, *self.port_eps.values(), *self.sw_ports.values()]:
            await ep.start(loop)
            ep.on_error = lambda exc, name=ep.name: self.log(
                "mgmt_udp_endpoint_error", level="warning", endpoint=name, error=str(exc)
            )
            self._endpoints.append(ep)

        self.log(
            "mgmt_fabric_started",
            vlan=MGMT_VLAN_NAME,
            identities={
                "mgmt_a": {"mac": MGMT_A_MAC, "ip": MGMT_A_IP},
                "mgmt_b": {"mac": MGMT_B_MAC, "ip": MGMT_B_IP},
                "nms": {"mac": NMS_MAC, "ip": NMS_IP},
            },
            udp_endpoints={
                "nms": f"127.0.0.1:{self.nms_ep.addr[1]}",  # type: ignore[union-attr]
                **{pid: f"127.0.0.1:{ep.addr[1]}" for pid, ep in self.port_eps.items()},  # type: ignore[union-attr]
                **{p: f"127.0.0.1:{self.sw_ports[p].addr[1]}" for p in SWITCH_PORTS},  # type: ignore[union-attr]
            },
            transport="本机 UDP 数据报承载完整 Ethernet II 帧字节；管理口 ARP 帧均为真实 UDP 实发",
        )

    async def close(self) -> None:
        self._closing = True
        for ep in self._endpoints:
            ep.close()
        self._endpoints.clear()
        self.log("mgmt_fabric_closed")

    def _sw_addr(self, sw_port: str) -> tuple[str, int]:
        return self.sw_ports[sw_port].addr  # type: ignore[return-value]

    def _peer_addr(self, sw_port: str) -> tuple[str, int]:
        if sw_port == P_NMS:
            return self.nms_ep.addr  # type: ignore[return-value]
        return self.port_eps[SWITCH_TO_PORT[sw_port]].addr  # type: ignore[return-value]

    # ------------------------------------------------------------------ #
    # 迷你交换机：源 MAC 学习 + 广播泛洪 / 已知单播精确转发
    # ------------------------------------------------------------------ #
    def _on_switch_datagram(self, ingress: str, data: bytes) -> None:
        try:
            frame = F.parse_ethernet(data)
        except ValueError as exc:
            self.log("mgmt_switch_bad_frame", level="warning", ingress=ingress, error=str(exc))
            return

        src_text = F.mac_str(frame.src_mac)
        learned = self.mac_table.get(frame.src_mac)
        if learned is None:
            self.mac_table[frame.src_mac] = ingress
            self.log("mgmt_mac_learned", mac=src_text, port_id=ingress,
                     port_label=PORT_LABEL[ingress])
        elif learned != ingress:
            self.mac_table[frame.src_mac] = ingress
            self.log("mgmt_mac_moved", level="warning", mac=src_text,
                     old_port_id=learned, new_port_id=ingress)

        raw = F.build_ethernet(frame.dst_mac, frame.src_mac, frame.ethertype, frame.payload)
        if frame.is_broadcast:
            egress = [p for p in SWITCH_PORTS if p != ingress]
            for port in egress:
                self.sw_ports[port].send(raw, self._peer_addr(port))
            self.log("mgmt_switch_flood_broadcast", ingress=ingress,
                     dst_mac=F.mac_str(frame.dst_mac),
                     ethertype=f"0x{frame.ethertype:04x}", egress_ports=egress)
            return

        out_port = self.mac_table.get(frame.dst_mac)
        if out_port is None or out_port == ingress:
            # 无表项或发往自己入端口：管理 VLAN 内不做未知单播泛洪（仿真安全策略），
            # 端口 MAC 固定且先发广播，正常流程下这里不会命中。
            self.log("mgmt_switch_drop_unknown_unicast", level="warning",
                     ingress=ingress, dst_mac=F.mac_str(frame.dst_mac),
                     reason="目的 MAC 无学习表项或与入端口相同")
            return
        self.sw_ports[out_port].send(raw, self._peer_addr(out_port))
        self.log("mgmt_switch_forward", ingress=ingress, egress_port=out_port,
                 dst_mac=F.mac_str(frame.dst_mac))

    # ------------------------------------------------------------------ #
    # 管理口收帧：旧地址应答、冲突检测、争用裁决、被探测防御
    # ------------------------------------------------------------------ #
    def _on_port_datagram(self, port_id: str, data: bytes) -> None:
        port = self.ports[port_id]
        try:
            frame = F.parse_ethernet(data)
        except ValueError:
            return
        if frame.ethertype != F.ETH_P_ARP:
            return
        arp = F.parse_arp(frame.payload)
        if arp is None:
            return

        # 防御：忽略自发自收的帧（交换机不会回注入端口，正常不会发生）
        if arp.sender_mac == port.mac_bytes:
            return

        sender_mac_text = F.mac_str(arp.sender_mac)
        sender_ip_text = F.ip_str(arp.sender_ip)
        current_ip_b = F.str_ip(port.current_ip)
        other = self._port_by_mac(arp.sender_mac)

        # 1) 探测窗冲突检测：其他口以“本口拟用新地址”为发送方 IPv4（SPA）的 ARP 帧
        #    （SPA 非零：占用者的通告/应答/普通请求；同址 Probe 的 SPA=0 在第 3 步处理）
        if (
            port.probing_target is not None
            and arp.sender_ip == port.probing_target
            and arp.sender_ip != F.ZERO_IP
        ):
            self.log(
                "mgmt_conflict_seen",
                level="warning",
                port_id=port.port_id,
                target_ip=F.ip_str(port.probing_target),
                conflict_mac=sender_mac_text,
                conflict_port_id=other.port_id if other else None,
                sender_ip=sender_ip_text,
                arp_opcode=arp.opcode,
                reason="探测窗内收到其他口以新地址为发送方 IPv4 的 ARP 帧",
            )
            port.conflict = MgmtConflict(
                f"地址 {F.ip_str(port.probing_target)} 已被 {sender_mac_text}（{sender_ip_text}）占用",
                sender_mac_text,
                other.port_id if other else None,
            )
            return

        # 2) ARP 请求目标为本口当前地址：单播应答；探测等候期间 current_ip 尚未切换，
        #    因此天然“继续应答旧地址”
        if arp.opcode == F.ARP_OP_REQUEST and arp.target_ip == current_ip_b:
            reply = F.build_arp_reply_frame(
                port.mac, port.current_ip, frame.src_mac, arp.sender_ip
            )
            self.port_eps[port_id].send(reply, self._sw_addr(port.sw_port))
            self.log(
                "mgmt_arp_reply_sent",
                port_id=port_id,
                replied_ip=port.current_ip,
                to_mac=sender_mac_text,
                probing=port.probing_target is not None,
                note="探测等候期间继续应答旧地址" if port.probing_target is not None else None,
            )
            # 现占用者防御：对方正在探测本口当前地址时，按 RFC 5227 立即发一份
            # 广播无偿 ARP（SPA=TPA=当前地址），对方在探测窗收到后以本口 MAC 拒绝改址
            if other is not None and other.probing_target == current_ip_b:
                self._send_announce(port, reason="mgmt_defend_announce")
            return

        # 3) 同址 Probe 争用：双方 SPA=0.0.0.0、TPA 都是本口拟用新地址
        if (
            arp.opcode == F.ARP_OP_REQUEST
            and arp.sender_ip == F.ZERO_IP
            and port.probing_target is not None
            and arp.target_ip == port.probing_target
            and other is not None
            and other.probing_target == port.probing_target
        ):
            self._handle_contention(port, other)

    def _handle_contention(self, port: MgmtPort, other: MgmtPort) -> None:
        """两口并行争用同一地址的确定性裁决（MAC 字典序，小者胜）。

        RFC 5227 规定探测窗内收到针对同一目标的 Probe 即视为冲突；两台样例口
        并行时双方都会收到对方的同址 Probe。为保证“同一地址最多一口启用”且
        结果可重复，这里用 MAC 字典序裁决：MAC 较小者忽略该 Probe 继续探测，
        较大者把实收 Probe 判为争用并拒绝改址（返回竞争口 MAC）。
        """
        target = port.probing_target
        target_text = F.ip_str(target) if target is not None else "?"
        i_win = port.mac_bytes < other.mac_bytes
        self.log(
            "mgmt_contention_probe",
            level="warning",
            port_id=port.port_id,
            other_port_id=other.port_id,
            target_ip=target_text,
            other_mac=other.mac,
            tie_break="本口 MAC 较小，忽略该同址 Probe 并继续探测" if i_win
            else "本口 MAC 较大，把实收同址 Probe 判为争用并拒绝改址",
        )
        if not i_win:
            port.conflict = MgmtConflict(
                f"与 {other.label}（{other.mac}）并行争用地址 {target_text}，按 MAC 裁决本口退出",
                other.mac,
                other.port_id,
            )

    def _port_by_mac(self, mac: bytes) -> Optional[MgmtPort]:
        for port in self.ports.values():
            if port.mac_bytes == mac:
                return port
        return None

    # ------------------------------------------------------------------ #
    # 改址主流程
    # ------------------------------------------------------------------ #
    async def change_address(self, port_id: str, req: MgmtChangeRequest) -> MgmtChangeResult:
        port = self.get_port(port_id)
        if port.lock.locked():
            raise MgmtBusy(f"管理口 {port_id} 已有改址流程在进行")
        async with port.lock:
            return await self._change_address_locked(port, req)

    async def _change_address_locked(
        self, port: MgmtPort, req: MgmtChangeRequest
    ) -> MgmtChangeResult:
        old_ip = port.current_ip
        target_b = F.str_ip(req.new_ip)
        target_text = req.new_ip
        probes_sent = 0
        window_started = time.monotonic()
        port.conflict = None

        port.probing_target = target_b
        port.probing_since_mono = time.monotonic()
        self.log(
            "mgmt_probe_started",
            port_id=port.port_id,
            mac=port.mac,
            old_ip=old_ip,
            target_ip=target_text,
            probe_count=req.probe_count,
            probe_interval_s=req.probe_interval_s,
            note="进入探测窗；等候期间继续应答旧地址；冲突判定只以实收 ARP 帧为准",
        )

        conflict: Optional[MgmtConflict] = None
        try:
            for i in range(1, req.probe_count + 1):
                # 通过本机 UDP 实发承载 ARP Probe 的以太网帧
                frame = F.build_arp_probe_frame(port.mac_bytes, target_b)
                self.port_eps[port.port_id].send(frame, self._sw_addr(port.sw_port))
                probes_sent += 1
                self.log(
                    "mgmt_arp_probe_sent",
                    port_id=port.port_id,
                    index=i,
                    probes_total=req.probe_count,
                    src_mac=port.mac,
                    spa="0.0.0.0",
                    tpa=target_text,
                    frame_len=len(frame),
                    ether_dst="ff:ff:ff:ff:ff:ff",
                )
                # 每份 Probe 后的观察窗：冲突由收帧回调写入 port.conflict
                await asyncio.sleep(req.probe_interval_s)
                if port.conflict is not None:
                    conflict = port.conflict
                    break
        finally:
            window_s = round(time.monotonic() - window_started, 4)
            port.probing_target = None
            port.probing_since_mono = None
            port.conflict = None

        if conflict is not None:
            self.log(
                "mgmt_change_rejected_conflict",
                level="warning",
                port_id=port.port_id,
                target_ip=target_text,
                conflict_mac=conflict.conflict_mac,
                conflict_port_id=conflict.conflict_port_id,
                probes_sent=probes_sent,
                probe_window_s=window_s,
                reason=conflict.reason,
            )
            return MgmtChangeResult(
                port_id=port.port_id,
                success=False,
                old_ip=old_ip,
                requested_ip=target_text,
                current_ip=port.current_ip,
                state=port.state,
                conflict_mac=conflict.conflict_mac,
                conflict_port_id=conflict.conflict_port_id,
                conflict_reason=conflict.reason,
                probes_sent=probes_sent,
                probe_window_s=window_s,
                announces_sent=0,
                message=(
                    f"拒绝改址：探测窗内发现 {target_text} 的占用/争用方 {conflict.conflict_mac}"
                    f"，本口保留旧地址 {old_ip}"
                ),
            )

        # ---- 探测窗无冲突：原子换址，之后只应答新地址 ----
        port.current_ip = target_text
        port.last_change_from = old_ip
        port.last_change_at = datetime.now(timezone.utc).isoformat()
        announces = 0
        for i in range(1, req.announce_count + 1):
            self._send_announce(port, index=i, reason="mgmt_arp_announce_sent")
            announces += 1
        self.log(
            "mgmt_address_committed",
            level="success",
            port_id=port.port_id,
            old_ip=old_ip,
            new_ip=target_text,
            mac=port.mac,
            announces_sent=announces,
            note="换址完成；后续只应答新地址",
        )
        return MgmtChangeResult(
            port_id=port.port_id,
            success=True,
            old_ip=old_ip,
            requested_ip=target_text,
            current_ip=port.current_ip,
            state=port.state,
            conflict_mac=None,
            conflict_port_id=None,
            conflict_reason=None,
            probes_sent=probes_sent,
            probe_window_s=window_s,
            announces_sent=announces,
            message=f"改址成功：{port.label} 已从 {old_ip} 切换到 {target_text}，探测窗内无冲突",
        )

    def _send_announce(self, port: MgmtPort, index: Optional[int] = None,
                       reason: str = "mgmt_arp_announce_sent") -> None:
        """ARP Announce（无偿 ARP）：SPA=TPA=当前地址，SHA=本口 MAC，以太网广播。"""
        frame = F.build_garp_frame(port.mac, port.current_ip)
        self.port_eps[port.port_id].send(frame, self._sw_addr(port.sw_port))
        self.log(
            reason,
            port_id=port.port_id,
            index=index,
            src_mac=port.mac,
            announced_ip=port.current_ip,
            frame_len=len(frame),
        )

    # ------------------------------------------------------------------ #
    # 样例网管主机：发 ARP 查询，接口返回实收应答
    async def nms_arp_query(self, target_ip: str, timeout_s: float) -> MgmtArpQueryResult:
        target_b = F.str_ip(target_ip)
        replies: list[F.ArpInfo] = []
        ready = asyncio.Event()

        def on_reply(arp: F.ArpInfo) -> None:
            if arp.opcode == F.ARP_OP_REPLY and arp.sender_ip == target_b:
                replies.append(arp)
                ready.set()

        self._nms_reply_cb = on_reply
        frame = F.build_arp_request_frame(NMS_MAC, NMS_IP, target_ip)
        started = time.monotonic()
        try:
            self.nms_ep.send(frame, self._sw_addr(P_NMS))  # type: ignore[union-attr]
            self.log(
                "mgmt_nms_query_sent",
                target_ip=target_ip,
                src_mac=NMS_MAC,
                sender_ip=NMS_IP,
                timeout_s=timeout_s,
            )
            try:
                await asyncio.wait_for(ready.wait(), timeout=timeout_s)
            except asyncio.TimeoutError:
                pass
        finally:
            elapsed = round(time.monotonic() - started, 4)
            self._nms_reply_cb = None

        if not replies:
            self.log("mgmt_nms_query_timeout", level="warning",
                     target_ip=target_ip, elapsed_s=elapsed)
            return MgmtArpQueryResult(
                target_ip=target_ip,
                answered=False,
                reply=None,
                reply_count=0,
                elapsed_s=elapsed,
                message=f"超时 {timeout_s}s 内未收到 {target_ip} 的 ARP 应答",
            )

        first = replies[0]
        self.log(
            "mgmt_nms_query_replied",
            level="success",
            target_ip=target_ip,
            reply_mac=F.mac_str(first.sender_mac),
            reply_ip=F.ip_str(first.sender_ip),
            reply_count=len(replies),
            elapsed_s=elapsed,
        )
        return MgmtArpQueryResult(
            target_ip=target_ip,
            answered=True,
            reply=MgmtArpReplyOut(
                sender_mac=F.mac_str(first.sender_mac),
                sender_ip=F.ip_str(first.sender_ip),
                target_mac=F.mac_str(first.target_mac),
                target_ip=F.ip_str(first.target_ip),
                opcode=first.opcode,
            ),
            reply_count=len(replies),
            elapsed_s=elapsed,
            message=f"实收 {target_ip} 的 ARP 应答：{F.mac_str(first.sender_mac)}",
        )

    def _on_nms_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            frame = F.parse_ethernet(data)
        except ValueError:
            return
        if frame.ethertype != F.ETH_P_ARP:
            return
        arp = F.parse_arp(frame.payload)
        if arp is None:
            return
        # 只把 ARP Reply 交给查询回调；GARP/请求等不污染查询结果
        if arp.opcode != F.ARP_OP_REPLY:
            return
        if self._nms_reply_cb is not None:
            self._nms_reply_cb(arp)

    # ------------------------------------------------------------------ #
    # 观测与复位
    # ------------------------------------------------------------------ #
    def snapshot(self) -> list[MgmtPortOut]:
        return [p.to_out() for p in self.ports.values()]

    def event_out(self) -> list[MgmtEventOut]:
        return [MgmtEventOut(**e) for e in self.events]

    async def reset(self) -> MgmtResetResult:
        """恢复两口初始 IPv4（MAC 固定不变），清空探测态；用于可重复自测/演示。"""
        for port in self.ports.values():
            if port.lock.locked():
                raise MgmtBusy(f"管理口 {port.port_id} 正在探测，无法复位")
        for port in self.ports.values():
            old = port.current_ip
            port.current_ip = port.initial_ip
            port.probing_target = None
            port.probing_since_mono = None
            port.last_change_at = None
            port.last_change_from = None
            if old != port.initial_ip:
                self._send_announce(port, reason="mgmt_reset_announce")
        self.log("mgmt_fabric_reset", level="warning",
                 ports={p.port_id: p.current_ip for p in self.ports.values()})
        return MgmtResetResult(
            reset=True,
            ports=self.snapshot(),
            message="两个管理口已恢复初始 IPv4（MAC 保持不变）",
        )
