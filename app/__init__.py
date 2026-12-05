"""虚拟网关换机断时长单 VLAN 演练台（含管理口改址演练）。

模块划分：
- ``app.frames``  样例以太网帧（Ethernet II / IPv4 / ICMP / ARP / ARP Probe）的手工编解码；
- ``app.models``  FastAPI 请求/响应模型与参数校验（演练参数 + 管理口改址/ARP 查询）；
- ``app.engine``  单 VLAN 虚拟网络、UDP 帧隧道、交换机 MAC 学习/老化/泛洪、
                  探测与无偿 ARP 时间线、恢复度量；
- ``app.mgmt``    管理 VLAN：两个样例管理口的 ARP Probe 改址状态机、冲突/争用裁决、
                  ARP Announce 与样例网管主机 ARP 查询；
- ``app.main``    FastAPI 路由、/docs 接口、lifespan 装配与内置控制台页面。
"""

__version__ = "1.1.0"
