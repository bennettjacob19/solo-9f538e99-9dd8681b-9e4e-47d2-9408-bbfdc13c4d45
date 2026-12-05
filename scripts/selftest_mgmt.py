#!/usr/bin/env python3
"""管理口改址演练 —— 自测脚本（仅用 Python 标准库）。

覆盖题目要求的三类必测场景 + 配套核对：

0. frame    ARP Probe 帧逐字节核对（RFC 5227：SPA=0.0.0.0、SHA=本口 MAC、
            TPA=目标地址、以太网广播），并核对管理 VLAN 初始身份与 ARP 查询；
1. success  成功改址：探测窗无冲突 → 换址 → 只应答新地址、不应答旧地址；
2. occupied 占用拒绝：对另一口已启用的地址改址，必须拒绝并返回对方 MAC、保留旧地址；
3. contention 两口争用：并行对同一空闲地址改址，恰好一口启用、另一口把实收同址
            Probe 判为争用并返回竞争口 MAC；并补一个“先后探测同一地址”的串行用例；
4. query    样例网管主机 ARP 查询：有主返回实收应答、无主超时无应答；
5. api      422/404/409 参数与状态校验。

用法：
    python scripts/selftest_mgmt.py                 # 对 http://127.0.0.1:8000 跑 HTTP 自测
    BASE_URL=http://host:8000 python scripts/selftest_mgmt.py
    python scripts/selftest_mgmt.py --inprocess    # 不依赖 HTTP，直接在进程内跑引擎
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

MGMT_A_MAC = "02:20:00:00:00:01"
MGMT_B_MAC = "02:20:00:00:00:02"
MGMT_A_IP = "192.168.20.11"
MGMT_B_IP = "192.168.20.12"
NMS_MAC = "02:20:00:00:00:fe"
NMS_IP = "192.168.20.254"

PASS = "PASS"
FAIL = "FAIL"


# --------------------------------------------------------------------------- #
# 断言收集
# --------------------------------------------------------------------------- #
class Checks:
    def __init__(self) -> None:
        self.items: list[tuple[bool, str, str]] = []

    def ok(self, cond: bool, desc: str, detail: str = "") -> None:
        self.items.append((bool(cond), desc, detail))

    def report(self) -> tuple[int, int]:
        for ok, desc, detail in self.items:
            print(f"  [{PASS if ok else FAIL}] {desc}" + (f"  | {detail}" if detail and not ok else ""))
        failed = sum(1 for ok, _, _ in self.items if not ok)
        return len(self.items), failed


# --------------------------------------------------------------------------- #
# 引擎适配层：HTTP 与进程内两种模式共用同一套测试逻辑
# --------------------------------------------------------------------------- #
class HttpAdapter:
    def __init__(self, base: str) -> None:
        self.base = base

    def _call(self, method: str, path: str, payload: dict | None = None,
              timeout: float = 15.0) -> tuple[int, Any]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json"} if data else {},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode()
                return resp.status, (json.loads(body) if body else None)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode()
            try:
                return exc.code, json.loads(body)
            except json.JSONDecodeError:
                return exc.code, body

    def reset(self) -> dict:
        _, r = self._call("POST", "/api/mgmt/reset")
        return r

    def ports(self) -> list[dict]:
        _, r = self._call("GET", "/api/mgmt/ports")
        return r

    def change(self, port_id: str, new_ip: str,
               probe_count: int = 3, probe_interval_s: float = 0.15) -> dict:
        _, r = self._call(
            "POST", f"/api/mgmt/ports/{port_id}/change-address",
            {"new_ip": new_ip, "probe_count": probe_count,
             "probe_interval_s": probe_interval_s, "announce_count": 2},
            timeout=20,
        )
        return r

    def change_raw(self, port_id: str, payload: dict) -> tuple[int, Any]:
        return self._call(
            "POST", f"/api/mgmt/ports/{port_id}/change-address", payload, timeout=20
        )

    def arp_query(self, target_ip: str, timeout_s: float = 0.6) -> dict:
        _, r = self._call(
            "POST", "/api/mgmt/arp-query",
            {"target_ip": target_ip, "timeout_s": timeout_s}, timeout=timeout_s + 5,
        )
        return r

    def events(self) -> list[dict]:
        _, r = self._call("GET", "/api/mgmt/events")
        return r


class InProcessAdapter:
    """直接驱动 MgmtFabric（asyncio），接口形状与 HttpAdapter 对齐。"""

    def __init__(self) -> None:
        sys.path.insert(0, str(REPO_ROOT))
        from app.mgmt import MgmtFabric  # noqa: E402
        from app.models import MgmtArpQueryRequest, MgmtChangeRequest  # noqa: E402
        self._MgmtChangeRequest = MgmtChangeRequest
        self._MgmtArpQueryRequest = MgmtArpQueryRequest
        self.fabric = MgmtFabric()
        self._loop = asyncio.new_event_loop()
        # 事件循环放在独立后台线程运行：并行场景中主线程会阻塞等待工作线程，
        # 所有协程经 run_coroutine_threadsafe 提交到该线程，避免循环被占死。
        self._loop_thread = threading.Thread(
            target=self._run_loop_forever, name="mgmt-inprocess-loop", daemon=True
        )
        self._loop_thread.start()
        self._submit(self.fabric.start()).result(timeout=10)

    def _run_loop_forever(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def _submit(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def _run(self, coro):
        return self._submit(coro).result(timeout=30)

    def shutdown(self) -> None:
        try:
            self._submit(self.fabric.close()).result(timeout=10)
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)

    def reset(self) -> dict:
        r = self._run(self.fabric.reset())
        return r.model_dump()

    def ports(self) -> list[dict]:
        return [p.model_dump() for p in self.fabric.snapshot()]

    def change(self, port_id: str, new_ip: str,
               probe_count: int = 3, probe_interval_s: float = 0.15) -> dict:
        req = self._MgmtChangeRequest(
            new_ip=new_ip, probe_count=probe_count,
            probe_interval_s=probe_interval_s, announce_count=2,
        )
        return self._run(self.fabric.change_address(port_id, req)).model_dump()

    def change_raw(self, port_id: str, payload: dict) -> tuple[int, Any]:
        # 进程内模式：参数校验交给 pydantic，异常映射成与 HTTP 一致的 422 语义
        try:
            req = self._MgmtChangeRequest(**payload)
        except Exception as exc:  # pydantic ValidationError
            return 422, {"detail": str(exc)}
        try:
            return 200, self._run(self.fabric.change_address(port_id, req)).model_dump()
        except KeyError:
            return 404, {"detail": f"未知管理口 ID: {port_id}"}
        except Exception as exc:  # MgmtBusy
            return 409, {"detail": str(exc)}

    def arp_query(self, target_ip: str, timeout_s: float = 0.6) -> dict:
        req = self._MgmtArpQueryRequest(target_ip=target_ip, timeout_s=timeout_s)
        r = self._run(self.fabric.nms_arp_query(req.target_ip, req.timeout_s))
        return r.model_dump()

    def events(self) -> list[dict]:
        return [e.model_dump() for e in self.fabric.event_out()]


# --------------------------------------------------------------------------- #
# 场景 0：帧结构 + 初始身份
# --------------------------------------------------------------------------- #
def check_frames(c: Checks) -> None:
    print("\n== 场景0 ARP Probe 帧逐字节核对与初始身份 ==")
    sys.path.insert(0, str(REPO_ROOT))
    from app import frames as F

    mac_b = F.str_mac(MGMT_A_MAC)
    ip_b = F.str_ip("192.168.20.77")
    frame = F.build_arp_probe_frame(mac_b, ip_b)
    c.ok(len(frame) == 42, "ARP Probe 以太网帧长度为 14+28=42 字节", f"len={len(frame)}")
    eth = F.parse_ethernet(frame)
    c.ok(eth.dst_mac == F.BROADCAST_MAC, "以太网目的 MAC 为广播 ff:ff:ff:ff:ff:ff")
    c.ok(eth.src_mac == mac_b, "以太网源 MAC 为发起口真实 MAC")
    c.ok(eth.ethertype == F.ETH_P_ARP, "ethertype=0x0806(ARP)")
    arp = F.parse_arp(eth.payload)
    assert arp is not None
    c.ok(arp.opcode == F.ARP_OP_REQUEST, "ARP 操作码=1(Request)")
    c.ok(arp.sender_mac == mac_b, "SHA=发起口 MAC")
    c.ok(arp.sender_ip == F.ZERO_IP, "SPA=0.0.0.0（RFC 5227 Probe 不暴露当前地址）",
         F.ip_str(arp.sender_ip))
    c.ok(arp.target_mac == F.ZERO_MAC, "THA=00:00:00:00:00:00")
    c.ok(arp.target_ip == ip_b, "TPA=拟启用的新地址", F.ip_str(arp.target_ip))

    garp = F.parse_arp(F.parse_ethernet(F.build_garp_frame(MGMT_A_MAC, MGMT_A_IP)).payload)
    assert garp is not None
    c.ok(garp.sender_ip == garp.target_ip == F.str_ip(MGMT_A_IP),
         "ARP Announce/GARP 的 SPA=TPA=本机地址")


def check_initial(adapter: Any, c: Checks) -> None:
    ports = {p["port_id"]: p for p in adapter.ports()}
    c.ok(set(ports) == {"mgmt-a", "mgmt-b"}, "同一 VLAN 内有两个样例管理口")
    a, b = ports["mgmt-a"], ports["mgmt-b"]
    c.ok(a["mac"] == MGMT_A_MAC and a["initial_ip"] == MGMT_A_IP and a["current_ip"] == MGMT_A_IP,
         "管理口 A 初始 MAC/IP 正确", json.dumps(a, ensure_ascii=False))
    c.ok(b["mac"] == MGMT_B_MAC and b["initial_ip"] == MGMT_B_IP and b["current_ip"] == MGMT_B_IP,
         "管理口 B 初始 MAC/IP 正确且与 A 不同", json.dumps(b, ensure_ascii=False))
    c.ok(a["mac"] != b["mac"] and a["initial_ip"] != b["initial_ip"], "两口初始 IPv4 与 MAC 均不同")
    c.ok(all(p["state"] == "idle" for p in ports.values()), "两口初始均为 idle")


# --------------------------------------------------------------------------- #
# 场景 1：成功改址
# --------------------------------------------------------------------------- #
def check_success(adapter: Any, c: Checks) -> None:
    print("\n== 场景1 成功改址（无冲突 → 换址 → 只应答新地址） ==")
    new_ip = "192.168.20.21"
    r = adapter.change("mgmt-a", new_ip)
    c.ok(r["success"] is True, "改址返回 success=true", json.dumps(r, ensure_ascii=False))
    c.ok(r["old_ip"] == MGMT_A_IP and r["current_ip"] == new_ip,
         "旧地址记录正确且当前地址已切换为新地址")
    c.ok(r["probes_sent"] == 3, "实发 3 份 ARP Probe", f"probes={r['probes_sent']}")
    c.ok(r["probe_window_s"] >= 0.4, "探测窗真实等待（>=2 个间隔）", f"window={r['probe_window_s']}")
    c.ok(r["announces_sent"] == 2 and r["conflict_mac"] is None,
         "换址后实发 2 份 ARP Announce 且无冲突 MAC")

    q_new = adapter.arp_query(new_ip)
    c.ok(q_new["answered"] and q_new["reply"]["sender_mac"] == MGMT_A_MAC
         and q_new["reply"]["sender_ip"] == new_ip,
         "网管查询新地址：实收 A 的应答（新 IP + A 的 MAC）",
         json.dumps(q_new.get("reply"), ensure_ascii=False))
    q_old = adapter.arp_query(MGMT_A_IP, timeout_s=0.4)
    c.ok(not q_old["answered"], "网管查询旧地址：无应答（换址后不再应答旧地址）",
         q_old["message"])

    ports = {p["port_id"]: p for p in adapter.ports()}
    c.ok(ports["mgmt-a"]["current_ip"] == new_ip and ports["mgmt-a"]["state"] == "idle",
         "换址后端口快照为新地址且回到 idle")
    c.ok(ports["mgmt-b"]["current_ip"] == MGMT_B_IP, "未参与改址的 B 口地址不变")

    evs = adapter.events()
    c.ok(any(e["event"] == "mgmt_arp_probe_sent" and e["detail"].get("spa") == "0.0.0.0"
             and e["detail"].get("tpa") == new_ip for e in evs),
         "事件流含承载 ARP Probe 的实发记录（SPA=0.0.0.0, TPA=新地址）")
    c.ok(any(e["event"] == "mgmt_address_committed" and e["detail"].get("new_ip") == new_ip
             for e in evs),
         "事件流含 mgmt_address_committed 换址提交记录")
    c.ok(any(e["event"] == "mgmt_arp_announce_sent" for e in evs),
         "事件流含换址后的 ARP Announce 实发记录")


# --------------------------------------------------------------------------- #
# 场景 2：占用拒绝
# --------------------------------------------------------------------------- #
def check_occupied(adapter: Any, c: Checks) -> None:
    print("\n== 场景2 占用拒绝（B 抢占 A 已启用的地址，返回对方 MAC，保留旧地址） ==")
    # 前置：A 先占用 .21（场景1 已完成；幂等再确保一次）
    adapter.reset()
    taken = adapter.change("mgmt-a", "192.168.20.21")
    c.ok(taken["success"], "前置：A 已启用 192.168.20.21")

    r = adapter.change("mgmt-b", "192.168.20.21")
    c.ok(r["success"] is False, "B 改址被拒绝 success=false", json.dumps(r, ensure_ascii=False))
    c.ok(r["conflict_mac"] == MGMT_A_MAC, "拒绝结果返回占用方 MAC（A 的 MAC）",
         f"conflict_mac={r['conflict_mac']}")
    c.ok(r["conflict_port_id"] == "mgmt-a", "可识别冲突方端口 mgmt-a")
    c.ok(r["current_ip"] == MGMT_B_IP and r["old_ip"] == MGMT_B_IP,
         "失败后 B 保留旧地址 192.168.20.12")
    c.ok(r["probes_sent"] >= 1 and r["announces_sent"] == 0,
         "拒绝前确实实发过 Probe，且失败不发 Announce",
         f"probes={r['probes_sent']} announces={r['announces_sent']}")

    q_b = adapter.arp_query(MGMT_B_IP, timeout_s=0.4)
    c.ok(q_b["answered"] and q_b["reply"]["sender_mac"] == MGMT_B_MAC,
         "B 旧地址仍正常应答（等候/失败期间继续应答旧地址）")
    q_taken = adapter.arp_query("192.168.20.21", timeout_s=0.4)
    c.ok(q_taken["answered"] and q_taken["reply"]["sender_mac"] == MGMT_A_MAC,
         "被争用地址仍只由 A 应答：同一地址最多一口启用")

    evs = adapter.events()
    c.ok(any(e["event"] == "mgmt_conflict_seen" for e in evs),
         "事件流含探测窗内以新地址为发送方 IPv4 的冲突检测事件")
    c.ok(any(e["event"] == "mgmt_change_rejected_conflict" for e in evs),
         "事件流含 mgmt_change_rejected_conflict 拒绝记录")
    c.ok(any(e["event"] == "mgmt_defend_announce" for e in evs),
         "事件流含现占用者 A 的防御性无偿 ARP（mgmt_defend_announce）")


# --------------------------------------------------------------------------- #
# 场景 3：两口争用（并行 + 串行）
# --------------------------------------------------------------------------- #
def check_contention_parallel(adapter: Any, c: Checks) -> None:
    print("\n== 场景3a 两口并行争用同一空闲地址（实收同址 Probe 判争用） ==")
    adapter.reset()
    target = "192.168.20.33"
    # 两个并发任务同时对同一目标发起改址
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_a = pool.submit(adapter.change, "mgmt-a", target, 5, 0.15)
        f_b = pool.submit(adapter.change, "mgmt-b", target, 5, 0.15)
        r_a, r_b = f_a.result(), f_b.result()

    results = {r["port_id"]: r for r in (r_a, r_b)}
    winners = [r for r in results.values() if r["success"]]
    losers = [r for r in results.values() if not r["success"]]
    c.ok(len(winners) == 1 and len(losers) == 1,
         "并行争用恰好一口成功、一口拒绝",
         json.dumps({k: v["success"] for k, v in results.items()}, ensure_ascii=False))
    if winners and losers:
        win, lose = winners[0], losers[0]
        winner_mac = MGMT_A_MAC if win["port_id"] == "mgmt-a" else MGMT_B_MAC
        loser_peer_mac = MGMT_B_MAC if win["port_id"] == "mgmt-a" else MGMT_A_MAC
        c.ok(win["current_ip"] == target, f"胜方 {win['port_id']} 启用目标地址")
        c.ok(lose["conflict_mac"] == winner_mac and lose["conflict_port_id"] == win["port_id"],
             "败方返回竞争口 MAC/端口", f"conflict={lose['conflict_mac']}")
        c.ok(lose["current_ip"] != target, "败方未占用目标地址（保留旧地址）",
             lose["current_ip"])
        c.ok(win["port_id"] == "mgmt-a", "MAC 字典序裁决确定性：MAC 较小的 A 获胜",
             f"winner={win['port_id']}")

    ports = {p["port_id"]: p for p in adapter.ports()}
    owners = [pid for pid, p in ports.items() if p["current_ip"] == target]
    c.ok(owners == ["mgmt-a"], "同一地址最终最多一口启用", str(owners))

    evs = adapter.events()
    tie = [e for e in evs if e["event"] == "mgmt_contention_probe"]
    c.ok(len(tie) >= 2, "两口都记录了实收同址 Probe 的争用裁决事件", f"count={len(tie)}")


def check_contention_sequential(adapter: Any, c: Checks) -> None:
    print("\n== 场景3b 先后探测同一地址（串行：后者拒绝并返回先启用者 MAC） ==")
    adapter.reset()
    target = "192.168.20.44"
    first = adapter.change("mgmt-b", target)
    c.ok(first["success"], "B 先成功启用 .44", json.dumps(first, ensure_ascii=False))
    second = adapter.change("mgmt-a", target)
    c.ok(not second["success"] and second["conflict_mac"] == MGMT_B_MAC,
         "A 后探测同址被拒绝，并返回 B 的 MAC",
         json.dumps({k: second.get(k) for k in ("success", "conflict_mac", "current_ip")},
                    ensure_ascii=False))
    c.ok(second["current_ip"] == MGMT_A_IP, "A 失败后保留旧地址")
    ports = {p["port_id"]: p for p in adapter.ports()}
    c.ok(ports["mgmt-b"]["current_ip"] == target and ports["mgmt-a"]["current_ip"] == MGMT_A_IP,
         "串行争用后地址归属唯一")


# --------------------------------------------------------------------------- #
# 场景 4：网管 ARP 查询
# --------------------------------------------------------------------------- #
def check_query(adapter: Any, c: Checks) -> None:
    print("\n== 场景4 样例网管主机 ARP 查询（实收应答核对当前地址） ==")
    adapter.reset()
    r_a = adapter.arp_query(MGMT_A_IP)
    c.ok(r_a["answered"] and r_a["reply"]["opcode"] == 2,
         "查询 A 初始地址收到 ARP Reply(opcode=2)")
    c.ok(r_a["reply"]["sender_mac"] == MGMT_A_MAC and r_a["reply"]["sender_ip"] == MGMT_A_IP
         and r_a["reply"]["target_mac"] == NMS_MAC and r_a["reply"]["target_ip"] == NMS_IP,
         "应答四元组（SHA/SPA/THA/TPA）逐字段正确",
         json.dumps(r_a["reply"], ensure_ascii=False))
    r_b = adapter.arp_query(MGMT_B_IP)
    c.ok(r_b["answered"] and r_b["reply"]["sender_mac"] == MGMT_B_MAC,
         "查询 B 初始地址返回 B 的 MAC")
    r_none = adapter.arp_query("192.168.20.99", timeout_s=0.4)
    c.ok(not r_none["answered"] and r_none["reply"] is None and r_none["reply_count"] == 0,
         "查询无人使用的地址：明确无应答而非伪造结果", r_none["message"])

    # 改址后查询口径同步：新地址有应答、旧地址无应答
    adapter.change("mgmt-a", "192.168.20.21")
    q_new = adapter.arp_query("192.168.20.21", timeout_s=0.4)
    q_old = adapter.arp_query(MGMT_A_IP, timeout_s=0.4)
    c.ok(q_new["answered"] and q_new["reply"]["sender_mac"] == MGMT_A_MAC,
         "改址后查询新地址返回 A 的 MAC")
    c.ok(not q_old["answered"], "改址后查询旧地址无应答")


# --------------------------------------------------------------------------- #
# 场景 5：API 校验
# --------------------------------------------------------------------------- #
def check_api(adapter: Any, c: Checks) -> None:
    print("\n== 场景5 接口校验（422 非法地址 / 404 未知口 / 409 同口并发） ==")
    adapter.reset()
    code, body = adapter.change_raw("mgmt-a", {"new_ip": "10.0.0.5"})
    c.ok(code == 422, "非管理 VLAN 地址返回 422", str(body)[:120])
    code, body = adapter.change_raw("mgmt-a", {"new_ip": "192.168.20.0"})
    c.ok(code == 422, "子网网络地址返回 422", str(body)[:120])
    code, body = adapter.change_raw("mgmt-a", {"new_ip": "not-an-ip"})
    c.ok(code == 422, "非法 IP 字符串返回 422", str(body)[:120])
    code, _ = adapter.change_raw("mgmt-x", {"new_ip": "192.168.20.50"})
    c.ok(code == 404, "未知管理口返回 404", f"code={code}")

    # 同口并发：第二个请求应收到 409（HTTP 模式）；进程内模式锁不可重入同样走 409
    def _long_change() -> tuple[int, Any]:
        return adapter.change_raw(
            "mgmt-a", {"new_ip": "192.168.20.61", "probe_count": 6, "probe_interval_s": 0.2}
        )
    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_long_change)
        time.sleep(0.12)  # 等第一个请求拿锁进入探测
        f2 = pool.submit(_long_change)
        code1, r1 = f1.result()
        code2, r2 = f2.result()
    c.ok(code1 == 200 and r1["success"], "同口第一个改址请求正常处理", f"code={code1}")
    c.ok(code2 == 409, "同口并发第二个请求返回 409 MgmtBusy", f"code={code2} body={str(r2)[:100]}")


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #
def run_all(adapter: Any) -> int:
    c = Checks()
    check_frames(c)
    adapter.reset()  # 保证从两口初始地址开始，可重复执行
    check_initial(adapter, c)
    check_success(adapter, c)
    check_occupied(adapter, c)
    check_contention_parallel(adapter, c)
    check_contention_sequential(adapter, c)
    check_query(adapter, c)
    check_api(adapter, c)
    total, failed = c.report()
    print("\n" + "=" * 78)
    print(f"管理口改址自测汇总：断言 {total} 条，通过 {total - failed} 条，失败 {failed} 条")
    if failed:
        print("自测结果: ❌ 未通过")
        return 1
    print("自测结果: ✅ 全部通过")
    return 0


def run_http(base: str) -> int:
    print("== 服务可达性 ==")
    with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
        health = json.loads(resp.read().decode())
        print(f"  GET /health -> {resp.status} {health}")
        assert health.get("status") == "ok"
    with urllib.request.urlopen(f"{base}/docs", timeout=5) as resp:
        docs_html = resp.read().decode(errors="replace")
        assert resp.status == 200 and "swagger" in docs_html.lower()
        print("  GET /docs -> 200 (Swagger UI)")
    _, spec = HttpAdapter(base)._call("GET", "/openapi.json")
    paths = spec.get("paths", {})
    required = {
        "/api/mgmt/ports", "/api/mgmt/ports/{port_id}/change-address",
        "/api/mgmt/arp-query", "/api/mgmt/events", "/api/mgmt/reset",
    }
    missing = required - set(paths)
    assert not missing, f"openapi 缺少管理口路径: {missing}"
    print(f"  GET /openapi.json 含全部 {len(required)} 个管理口路径 ✓")
    return run_all(HttpAdapter(base))


def main() -> int:
    parser = argparse.ArgumentParser(description="管理口改址演练自测")
    parser.add_argument("--base-url", default=os.environ.get("BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--inprocess", action="store_true", help="直接在进程内运行 MgmtFabric")
    args = parser.parse_args()

    print("=" * 78)
    print("管理口改址（ARP Probe/Announce）演练 · 自测")
    print(f"模式: {'inprocess' if args.inprocess else 'HTTP ' + args.base_url}")
    print("=" * 78)

    if args.inprocess:
        adapter = InProcessAdapter()
        try:
            return run_all(adapter)
        finally:
            adapter.shutdown()
    return run_http(args.base_url.rstrip("/"))


if __name__ == "__main__":
    raise SystemExit(main())
