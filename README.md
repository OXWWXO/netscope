<h1 align="center"><a href="https://oxwwxo.github.io/netscope/"><img src="docs/cover.svg" width="100%" alt="NetScope · 一次连接，分段来看"></a></h1>

[![Offline diagnostics tests](https://github.com/OXWWXO/netscope/actions/workflows/test.yml/badge.svg)](https://github.com/OXWWXO/netscope/actions/workflows/test.yml)
[![Online demo](https://img.shields.io/badge/在线示例报告-demo.html-0F766E)](https://oxwwxo.github.io/netscope/)

**“能连上，但打开慢”到底慢在哪？** NetScope 把同一次 HTTP(S) 访问拆成地址解析、TCP 连接、TLS 握手和 HTTP 状态行四段，逐次显示耗时与最早失败的阶段。只测你指定的一个目标，不扫网段或端口，不做抓包，不上传任何结果。

**零安装看效果：** 直接在线预览 [示例报告](https://oxwwxo.github.io/netscope/)，或解压后双击 [examples/demo.html](examples/demo.html)。这个文件可以断网打开；其中 4 次观测是合成数据，不是实测。第 2 次返回 503，说明收到了 HTTP 响应但服务不可用；第 3 次停在 TCP，后续阶段显示「未执行」。因此未取得状态行的比例是 1/4，而非 2/4。

## Windows 快速开始

推荐使用 **Python 3.12**（Windows 和 Linux 均在 CI 测试；代码目标为 Python 3.9+，较旧版本未在当前 CI 环境验证），不需要管理员权限、pip 包或 API 密钥。在项目目录双击 **start.cmd**，选 2 并输入你有权访问的单个 HTTP(S) 地址。默认 3 次，只在控制台显示；要保存，输入新的 HTML 文件名。选 1 直接打开离线示例。

也可以在终端执行。先在一个终端启动仅供本机访问的示例服务，不必访问公网：

```powershell
py -3 -m http.server 8000 --bind 127.0.0.1 --directory examples
```

另开一个终端（仍在项目目录），运行真实的回环测试：

```powershell
py -3 netscope.py probe http://127.0.0.1:8000/demo.html --samples 3 --timeout 2 --out local-report.html --json local-report.json
```

用浏览器打开 local-report.html；完成后在第一个终端按 Ctrl+C 停止示例服务。Linux/macOS 把 `py -3` 换成 `python3`。纯离线重新渲染示例：`python3 netscope.py demo --out demo-copy.html`。输出不覆盖已有文件。

## 指标口径

| 阶段 | 起止与边界 |
|---|---|
| DNS | 系统 getaddrinfo，包含线程调度、系统缓存或字面 IP 解析；不是纯粹的 DNS 往返时延。 |
| TCP | 新建连接至首个连通的候选地址（同一主机、同一端口）；包含先前候选失败的时间。 |
| TLS | 在已建立的 TCP 连接上握手并验证目标证书；明文 HTTP 标为「不适用」，不会关掉证书检查来重试。 |
| HTTP | 发送固定 HEAD 请求至读完首个有效 HTTP/1.0 或 HTTP/1.1 状态行；不是首字节精确计时或完整页面速度。不会跟随重定向或展示响应头/内容。 |

每阶段独立计时，各阶段中位数只计该阶段成功样本。403、405、503 等保留状态码，不算连接失败，1xx 是临时状态而非最终业务结果。「未取得状态行」包括解析、连接、证书或 HTTP 读取等失败，**不是丢包率**。此工具不发送 ICMP、不测带宽、抖动或 VPN 提供商质量，不据此给服务排名。

## 流量与隐私

- 默认 3 次，最多 10 次，相邻样本间隔 0.25 秒；每阶段超时默认 3 秒，可设 0.25–10 秒。系统解析调用超时后，底层解析线程可能短暂继续，由系统结束。失败后不再执行本次的后续阶段。
- 明确执行 probe 才解析并连接目标；目标和 DNS 解析方仍能看到相应请求。直连，不读取代理环境变量、浏览器会话、Cookie 或凭据；不模拟浏览器的 HTTP/2、HTTP/3、代理链或并行地址竞争。系统级路由/VPN 仍可能生效。
- 路径会发送给目标；请勿在路径中放密钥或个人信息。拒绝含用户名密码、查询串或片段的 URL。报告默认只保留协议、端口、分阶段耗时、状态码及分类错误，不记录 IP、主机名、路径、系统信息、响应头或原始错误。
- 可选 `--include-host` 会写入目标主机（输入 IP 时也会写入该 IP）；分享前检查。`--out` 才写本地 HTML；显式加 `--json` 才同时导出 JSON。不联网加载字体、脚本或统计。命令行历史可能保存你输入的 URL，不希望留下历史可用交互模式。
- 单次少量观测受缓存、路由与目标端行为影响，不能据此断定根因。返回码：0 至少收到一个有效状态行；1 全部未取得状态行；2 参数或文件错误。

## 验证

```powershell
py -3 -m unittest discover -s tests -v
```

测试限定在回环、合成样本与模拟故障；如安装 OpenSSL 命令行还会临时生成本机证书，验证 HTTPS 信任成功与不受信任时的失败。证书只在测试进程里使用，不会装入系统。GitHub Actions 配置覆盖 Windows 和 Linux；配置存在不代表在线 CI 已运行。
