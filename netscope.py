"""NetScope: opt-in, single-target connection diagnostics. Python 3.9+."""
import argparse
import html
import ipaddress
import json
import math
import queue
import re
import socket
import ssl
import statistics
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

PHASES = ("dns", "tcp", "tls", "http")
NAMES = {"dns": "DNS 地址解析", "tcp": "TCP 连接", "tls": "TLS 握手", "http": "HTTP 状态行"}
REASONS = {"timeout":"超时", "resolve":"地址解析失败", "refused":"连接被拒绝", "certificate":"证书验证失败", "protocol":"协议或响应异常", "network":"网络或系统错误"}
BASE = Path(__file__).resolve().parent

@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path: str
    @property
    def authority(self):
        host = "[" + self.host + "]" if ":" in self.host else self.host
        return host if self.port == (443 if self.scheme == "https" else 80) else f"{host}:{self.port}"

def parse_target(raw):
    if not raw or len(raw) > 2048 or any(ord(c) <= 32 or ord(c) == 127 or c in "\\?#" for c in raw):
        raise ValueError("请输入单个 HTTP(S) 地址，不含空白、查询串、反斜杠或片段。")
    try:
        u = urlsplit(raw)
        if u.scheme not in ("http","https") or not u.hostname or "@" in u.netloc or "%" in u.hostname:
            raise ValueError
        if not re.fullmatch(r"(?:\[[^\]]+\]|[^:\[\]]+)(?::[0-9]+)?", u.netloc): raise ValueError
        host = u.hostname.encode("idna").decode("ascii")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part) for part in host.removesuffix(".").split(".")):
                raise ValueError
        port = u.port if u.port is not None else (443 if u.scheme == "https" else 80)
        if not 1 <= port <= 65535 or u.netloc.endswith(":"): raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError("地址无效。请使用单个 http:// 或 https:// 地址，不要包含用户名或密码。") from None
    return Target(u.scheme,host,port,quote(u.path or "/",safe="/%:!$&'()*+,;=-._~"))

def resolve(target, timeout):
    # OS resolver calls do not honor socket timeouts on every platform.
    results = queue.Queue(maxsize=1)
    def work():
        try: results.put((True, socket.getaddrinfo(target.host, target.port, type=socket.SOCK_STREAM)))
        except OSError as err: results.put((False, err))
    threading.Thread(target=work, daemon=True).start()
    try: ok, value = results.get(timeout=timeout)
    except queue.Empty: raise TimeoutError from None
    if not ok: raise value
    if not value: raise socket.gaierror()
    return value

def left(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0: raise TimeoutError
    return seconds

def connect(addresses, timeout):
    deadline = time.monotonic() + timeout
    last = OSError()
    for family, kind, proto, _, addr in addresses:
        remaining = left(deadline)
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(remaining)
            sock.connect(addr)
            return sock
        except OSError as exc:
            last = exc
            if sock is not None: sock.close()
    raise last

def head(sock, target, timeout):
    deadline = time.monotonic() + timeout
    req = f"HEAD {target.path} HTTP/1.1\r\nHost: {target.authority}\r\nUser-Agent: NetScope/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    sock.settimeout(left(deadline))
    sock.sendall(req.encode("ascii"))
    buf = bytearray()
    while b"\n" not in buf and len(buf) < 4096:
        sock.settimeout(left(deadline))
        chunk = sock.recv(min(512,4096-len(buf)))
        if not chunk: break
        buf.extend(chunk)
    line, sep, _ = bytes(buf).partition(b"\n")
    match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r", line)
    if not sep or not match: raise ValueError
    return int(match[1])

def reason(error):
    if isinstance(error, ssl.SSLCertVerificationError): return "certificate"
    if isinstance(error, (TimeoutError,socket.timeout)): return "timeout"
    if isinstance(error, socket.gaierror): return "resolve"
    if isinstance(error, ConnectionRefusedError): return "refused"
    if isinstance(error, (ValueError, ssl.SSLError)): return "protocol"
    return "network"

def measure(target, timeout, context=None):
    row = {"phases": {p:{"state":"skip"} for p in PHASES}}
    if target.scheme == "http": row["phases"]["tls"] = {"state":"na"}
    sock = None
    try:
        for p in PHASES:
            if row["phases"][p]["state"] == "na": continue
            start = time.perf_counter()
            try:
                if p == "dns": addresses = resolve(target, timeout)
                elif p == "tcp": sock = connect(addresses, timeout)
                elif p == "tls":
                    sock.settimeout(timeout)
                    sock = context.wrap_socket(sock, server_hostname=target.host)
                else: row["status"] = head(sock,target,timeout)
            except (OSError,ValueError) as e:
                row["phases"][p] = {"state":"fail","reason":reason(e),"ms":round((time.perf_counter()-start)*1000,2)}
                break
            row["phases"][p] = {"state":"ok","ms":round((time.perf_counter()-start)*1000,2)}
    finally:
        if sock is not None: sock.close()
    return row

def run_probe(target, count, timeout, include_host=False, pause=0.25):
    if not 1 <= count <= 10 or not math.isfinite(timeout) or not .25 <= timeout <= 10:
        raise ValueError("样本须为 1–10，单阶段超时须为 0.25–10 秒。")
    context = ssl.create_default_context() if target.scheme == "https" else None
    data = {"format":1, "demo":False, "scheme":target.scheme, "port":target.port, "samples":[]}
    if include_host: data["host"] = target.host
    for i in range(count):
        if i: time.sleep(pause)
        data["samples"].append(measure(target,timeout,context))
    return data

def medians(data):
    return {p:statistics.median(xs) if (xs := [s["phases"][p]["ms"] for s in data["samples"] if s["phases"][p]["state"] == "ok"]) else None for p in PHASES}

def observations(samples):
    """Describe limited evidence, not a root-cause diagnosis."""
    hints = {"dns":"检查目标主机名及本机解析设置。","tcp":"检查目标端口与服务监听状态；仅凭本次观测不能确定是服务、路由还是策略。","tls":"检查系统时间、目标主机名和证书信任链，不要关闭证书验证。","http":"服务已接受连接，但未返回可解析的 HTTP 状态行；确认端口上运行的是 HTTP(S)。"}
    notes = []
    for p in PHASES:
        failed = sum(s["phases"][p]["state"] == "fail" for s in samples)
        if failed: notes.append(f"{failed} 次停在{NAMES[p]}。{hints[p]}")
    statuses = [s["status"] for s in samples if "status" in s]
    if any(400 <= v < 600 for v in statuses): notes.append("另请留意 4xx / 5xx：它们是对 HEAD 请求的服务响应，不是网络丢包。可在目标服务侧核对请求方法或服务状态。")
    if any(300 <= v < 400 for v in statuses): notes.append("收到重定向状态；本工具没有访问跳转后的地址。")
    if not notes: notes.append("本轮所有样本都取得了 HTTP 状态行。少量结果不能证明连接始终稳定，也不能代表完整网页体验。")
    return "".join("<li>" + note + "</li>" for note in notes)

def render(data):
    samples = data["samples"]
    n = len(samples)
    count = sum("status" in s for s in samples)
    meds = medians(data)
    max_ms = max([m for m in meds.values() if m is not None] + [1])
    bars = []
    for p in PHASES:
        val = meds[p]
        ok = sum(s["phases"][p]["state"]=="ok" for s in samples)
        bars.append(f'<div class="bar"><b>{NAMES[p]}</b><div class="track"><i style="width:{100*val/max_ms if val is not None else 0:.2f}%"></i></div><span>{f"{val:.2f} ms" if val is not None else "无样本"}</span><small>{ok} 次成功</small></div>')
    def cell(s,p):
        a = s["phases"][p]
        if a["state"] == "ok": return f'<td>{a["ms"]:.2f} ms</td>'
        if a["state"] == "fail": return f'<td class="bad">{REASONS[a["reason"]]}<br><small>{a["ms"]:.2f} ms</small></td>'
        return '<td class="muted">' + ("不适用" if a["state"]=="na" else "未执行") + "</td>"
    rows = "".join(f'<tr><th scope="row">#{i}</th>'+ "".join(cell(s,p) for p in PHASES)+f'<td>{s.get("status","—")}</td></tr>' for i,s in enumerate(samples,1))
    badge = "示例数据 · 未联网" if data["demo"] else "实测记录 · 单一目标"
    meta = html.escape(data.get("host","目标已隐藏")) + f' · {html.escape(data["scheme"].upper())} / {int(data["port"])}'
    template = (BASE/"report.html").read_text(encoding="utf-8")
    return template.replace("{{BADGE}}",badge).replace("{{META}}",meta).replace("{{N}}",str(n)).replace("{{COUNT}}",str(count)).replace("{{RATE}}",f"{(n-count)/n:.0%}").replace("{{BARS}}","".join(bars)).replace("{{ROWS}}",rows).replace("{{NOTES}}",observations(samples))

def save(data,out,js):
    dest = Path(out)
    if js and dest.resolve() == Path(js).resolve(): raise ValueError("HTML 和 JSON 需要不同的文件路径。")
    for path in (dest,Path(js) if js else None):
        if path and path.exists(): raise ValueError("输出文件已存在，请更换新文件名，避免覆盖。")
    with dest.open("x",encoding="utf-8") as f: f.write(render(data))
    if js:
        with Path(js).open("x",encoding="utf-8") as f: json.dump(data,f,ensure_ascii=False,indent=2)

def main(argv=None):
    parser = argparse.ArgumentParser(description="NetScope · 单目标分阶段连接观测")
    subs = parser.add_subparsers(dest="command")
    subs.add_parser("interactive",help="交互输入单目标，不保存命令行历史中的 URL")
    for name in ("demo","probe"):
        sub = subs.add_parser(name)
        sub.add_argument("--out",help="可选：另存独立 HTML 报告，不覆盖已有文件")
        sub.add_argument("--json",help="可选：同时写出匿名 JSON（须指定 --out）")
        if name == "probe":
            sub.add_argument("url",help="单个 HTTP(S) 地址（不含凭据、查询或片段）")
            sub.add_argument("--samples",type=int,default=3)
            sub.add_argument("--timeout",type=float,default=3)
            sub.add_argument("--include-host",action="store_true",help="将主机名保存在报告中")
    a = parser.parse_args(argv)
    if not a.command or a.command == "interactive":
        if not a.command: print("1：查看离线示例路径　2：检测自己选择的单个 HTTP(S) 地址")
        choice = "2" if a.command == "interactive" else input("请选择 [1]：").strip()
        if choice in ("","1"):
            print("离线报告："+str(BASE / "examples" / "demo.html")); return 0
        if choice != "2": print("已取消。"); return 1
        uri = input("目标地址：").strip()
        output = input("另存 HTML？输入新文件名，直接回车不保存：").strip()
        return main(["probe",uri]+(["--out",output] if output else []))
    if a.json and not a.out: parser.error("--json 须同时指定 --out")
    try:
        data = json.loads((BASE/"examples"/"fixture.json").read_text(encoding="utf-8")) if a.command=="demo" else run_probe(parse_target(a.url),a.samples,a.timeout,a.include_host)
        if data["demo"]: print("离线示例 · 合成数据，未联网")
        for i,s in enumerate(data["samples"],1):
            print(f'#{i} '+ " | ".join(NAMES[p]+": "+({"ok":str(s["phases"][p].get("ms",""))+" ms","fail":REASONS.get(s["phases"][p].get("reason"),""),"skip":"未执行","na":"不适用"}[s["phases"][p]["state"]]) for p in PHASES)+f' | HTTP {s.get("status","—")}')
        if a.out:
            save(data,a.out,a.json)
            print("已写入："+str(Path(a.out).resolve()))
        return 0 if any("status" in s for s in data["samples"]) else 1
    except (ValueError,OSError) as err:
        print(str(err) if isinstance(err, ValueError) else "文件或系统操作失败，请检查输出路径及权限。",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
