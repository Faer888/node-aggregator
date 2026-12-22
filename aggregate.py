#!/usr/bin/env python3
"""
节点聚合器 v2
抓取9个公开免费节点源 -> 解析归一化 -> 按完整凭据去重 -> 过滤无效节点
-> TCP延迟测试(仅TCP协议) -> GeoIP地区识别 -> 按地区限量输出
输出: sub.txt / sub-base64.txt (v2rayN, v2rayNG) + clash.yaml (FlClash, Clash Meta/Verge)

依赖: pip install requests pyyaml
环境变量: SKIP_TCP=1 跳过测速(本地调试用)
"""

import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import parse_qs, quote, unquote, urlencode

import requests
import yaml

if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SOURCES = [
    {"name": "VPNGate", "url": "https://www.vpngate.net/api/iphone/", "format": "vpngate"},
    {"name": "Pawdroid/Free-servers", "url": "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub", "format": "base64_uri"},
    {"name": "ermaozi/get_subscribe", "url": "https://blog.ermao.net/sub/clash/ermao.net", "format": "clash"},
    {"name": "ripaojiedian/freenode", "url": "https://raw.githubusercontent.com/ripaojiedian/freenode/main/clash", "format": "clash"},
    {"name": "snakem982/proxypool", "url": "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta-2.yaml", "format": "clash"},
    {"name": "haiwanai/free-nodes", "url": "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.yaml", "format": "clash"},
    {"name": "passionsu-su/free-nodes", "url": "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/clash/all.yaml", "format": "clash"},
    {"name": "Au1rxx/free-vpn-subscriptions", "url": "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/clash.yaml", "format": "clash"},
    {"name": "sunmiao4458/free-proxy-airport", "url": "https://sunmiao4458.github.io/free-proxy-airport/clash.yaml", "format": "clash"},
    {"name": "lemonnova/free-clash-nodes", "url": "https://raw.githubusercontent.com/lemonnova/free-clash-nodes/main/clash.yaml", "format": "clash"},
    {"name": "Komeiji6/Clash-config", "url": "https://raw.githubusercontent.com/Komeiji6/Clash-config/main/cmfa-merged-config.yaml", "format": "clash"},
    {"name": "passionsu-su/free-nodes-cn", "url": "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/clash/cn.yaml", "format": "clash"},
    {"name": "clash-sub-4bu", "url": "https://clash-sub-4bu.pages.dev/clash.yaml", "format": "clash"},
    {"name": "fuzhang.net", "url": "https://fuzhang.net/proxy/clash.yaml", "format": "clash"},
    {"name": "free-nodes/v2rayfree", "url": "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub", "format": "base64_uri"},
    {"name": "MustafaBaqer/VestraNet-Nodes", "url": "https://raw.githubusercontent.com/MustafaBaqer/VestraNet-Nodes/main/subscriptions/mix-normal.txt", "format": "uri_lines"},
]

TCP_TIMEOUT = 3
TCP_WORKERS = 80
PER_REGION_CAP = None    # 不设地区限量
TOTAL_CAP = None         # 不设总数上限
UDP_TYPES = {"hysteria2", "tuic"}   # UDP协议不做TCP测速
SUPPORTED = {"vmess", "vless", "trojan", "ss", "hysteria2", "tuic", "anytls"}

COUNTRY_NAMES = {
    "US": "美国", "HK": "香港", "JP": "日本", "SG": "新加坡", "KR": "韩国",
    "TW": "中国台湾", "GB": "英国", "DE": "德国", "FR": "法国", "NL": "荷兰",
    "CA": "加拿大", "AU": "澳大利亚", "IN": "印度", "RU": "俄罗斯", "BR": "巴西",
    "IT": "意大利", "ES": "西班牙", "SE": "瑞典", "CH": "瑞士", "NO": "挪威",
    "FI": "芬兰", "DK": "丹麦", "PL": "波兰", "CZ": "捷克", "RO": "罗马尼亚",
    "BG": "保加利亚", "HU": "匈牙利", "AT": "奥地利", "BE": "比利时", "IE": "爱尔兰",
    "PT": "葡萄牙", "GR": "希腊", "TR": "土耳其", "UA": "乌克兰", "IL": "以色列",
    "AE": "阿联酋", "ZA": "南非", "MX": "墨西哥", "AR": "阿根廷", "TH": "泰国",
    "VN": "越南", "MY": "马来西亚", "ID": "印尼", "PH": "菲律宾", "NZ": "新西兰",
    "CN": "中国", "XX": "未知", "CY": "塞浦路斯", "EE": "爱沙尼亚", "KZ": "哈萨克斯坦",
    "RS": "塞尔维亚", "BZ": "伯利兹", "NP": "尼泊尔", "LK": "斯里兰卡", "KH": "柬埔寨",
    "LV": "拉脱维亚", "MD": "摩尔多瓦", "HR": "克罗地亚", "LT": "立陶宛", "GE": "格鲁吉亚",
    "IS": "冰岛", "AL": "阿尔巴尼亚", "LU": "卢森堡", "SK": "斯洛伐克", "ME": "黑山",
    "SC": "塞舌尔", "CW": "库拉索", "IQ": "伊拉克", "IR": "伊朗", "SI": "斯洛文尼亚",
    "MT": "马耳他", "MC": "摩纳哥", "AD": "安道尔", "LI": "列支敦士登", "SM": "圣马力诺",
}
COUNTRY_FLAGS = {
    "US": "🇺🇸", "HK": "🇭🇰", "JP": "🇯🇵", "SG": "🇸🇬", "KR": "🇰🇷",
    "TW": "🇹🇼", "GB": "🇬🇧", "DE": "🇩🇪", "FR": "🇫🇷", "NL": "🇳🇱",
    "CA": "🇨🇦", "AU": "🇦🇺", "IN": "🇮🇳", "RU": "🇷🇺", "BR": "🇧🇷",
    "IT": "🇮🇹", "ES": "🇪🇸", "SE": "🇸🇪", "CH": "🇨🇭", "NO": "🇳🇴",
    "FI": "🇫🇮", "DK": "🇩🇰", "PL": "🇵🇱", "CZ": "🇨🇿", "RO": "🇷🇴",
    "BG": "🇧🇬", "HU": "🇭🇺", "AT": "🇦🇹", "BE": "🇧🇪", "IE": "🇮🇪",
    "PT": "🇵🇹", "GR": "🇬🇷", "TR": "🇹🇷", "UA": "🇺🇦", "IL": "🇮🇱",
    "AE": "🇦🇪", "ZA": "🇿🇦", "MX": "🇲🇽", "AR": "🇦🇷", "TH": "🇹🇭",
    "VN": "🇻🇳", "MY": "🇲🇾", "ID": "🇮🇩", "PH": "🇵🇭", "NZ": "🇳🇿",
    "CN": "🇨🇳", "XX": "🌍",
}

HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}


def flag_of(cc):
    if cc in COUNTRY_FLAGS: return COUNTRY_FLAGS[cc]
    if len(cc) == 2 and cc.isalpha():
        return chr(0x1F1E6 + ord(cc[0]) - 65) + chr(0x1F1E6 + ord(cc[1]) - 65)
    return "🌍"

def fetch_source(source):
    for attempt in range(2):
        try:
            r = requests.get(source["url"], timeout=90 if source.get("format") == "vpngate" else 20, headers=HEADERS)
            r.raise_for_status()
            return r.text
        except Exception as e:
            if attempt == 1:
                print(f"  [!] 抓取 {source['name']} 失败: {e}")
            time.sleep(2)
    return None


def b64decode_loose(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def new_node(**kw):
    base = dict(type="", server="", port=0, name="", uuid="", password="",
                cipher="", alter_id=0, network="tcp", tls=False, sni="",
                host="", path="", service_name="", flow="", fingerprint="",
                reality_pbk="", reality_sid="", skip_cert=False, plugin="",
                plugin_opts="", obfs="", obfs_password="", alpn="",
                congestion="", udp_relay_mode="", latency=None, source="",
                ovpn_proto="tcp", ovpn_ca="", ovpn_cert="", ovpn_key="",
                ovpn_cipher="", ovpn_auth="")
    base.update(kw)
    return base


# ========== 解析: VPNGate OpenVPN ==========

def parse_vpngate(text, source_name="VPNGate"):
    nodes = []
    for line in text.splitlines():
        if not line or line.startswith("*") or line.startswith("#"):
            continue
        parts = line.split(",")
        if len(parts) < 15:
            continue
        ip, cc = parts[1].strip(), parts[6].strip()
        try:
            cfg = base64.b64decode(parts[14]).decode("utf-8", "ignore")
        except Exception:
            continue
        def block(tag):
            m = re.search(rf"<{tag}>(.*?)</{tag}>", cfg, re.S)
            return m.group(1).strip() if m else ""
        remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
        proto = re.search(r"^proto\s+(\S+)", cfg, re.M)
        cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
        auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
        if not remote or not block("ca"):
            continue
        nodes.append(new_node(
            type="openvpn", server=remote.group(1), port=int(remote.group(2)),
            name=f"VPNGate-{cc}-{ip}", source=source_name,
            ovpn_proto=(proto.group(1) if proto else "tcp").replace("-client", ""),
            ovpn_ca=block("ca"), ovpn_cert=block("cert"), ovpn_key=block("key"),
            ovpn_cipher=cipher.group(1) if cipher else "",
            ovpn_auth=auth.group(1) if auth else ""))
    return nodes


# ========== 解析: Clash YAML ==========

def parse_clash_yaml(text, source_name=""):
    try:
        data = yaml.safe_load(text)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    nodes = []
    for p in data.get("proxies") or []:
        if not isinstance(p, dict):
            continue
        t = str(p.get("type", "")).lower()
        if t == "hy2":
            t = "hysteria2"
        if t not in SUPPORTED:
            continue
        server = str(p.get("server", "")).strip()
        try:
            port = int(p.get("port", 0))
        except (TypeError, ValueError):
            continue
        if not server or not (0 < port < 65536):
            continue
        ws = p.get("ws-opts") or {}
        grpc = p.get("grpc-opts") or {}
        reality = p.get("reality-opts") or {}
        headers = ws.get("headers") or {}
        plugin_opts = p.get("plugin-opts") or {}
        if isinstance(plugin_opts, dict):
            plugin_opts = ";".join(f"{k}={v}" for k, v in plugin_opts.items())
        alpn = p.get("alpn") or ""
        if isinstance(alpn, list):
            alpn = ",".join(alpn)
        nodes.append(new_node(
            type=t, server=server, port=port,
            name=str(p.get("name", "")),
            uuid=str(p.get("uuid", "") or ""),
            password=str(p.get("password", "") or ""),
            cipher=str(p.get("cipher", "") or ""),
            alter_id=int(p.get("alterId", 0) or 0) if str(p.get("alterId", 0)).isdigit() else 0,
            network=str(p.get("network", "tcp") or "tcp").lower(),
            tls=bool(p.get("tls", False)),
            sni=str(p.get("servername") or p.get("sni") or ""),
            host=str(headers.get("Host") or headers.get("host") or p.get("host") or ""),
            path=str(ws.get("path") or p.get("path") or ""),
            service_name=str(grpc.get("grpc-service-name") or ""),
            flow=str(p.get("flow", "") or ""),
            fingerprint=str(p.get("client-fingerprint", "") or ""),
            reality_pbk=str(reality.get("public-key", "") or ""),
            reality_sid=str(reality.get("short-id", "") or ""),
            skip_cert=bool(p.get("skip-cert-verify", False)),
            plugin=str(p.get("plugin", "") or ""),
            plugin_opts=str(plugin_opts or ""),
            obfs=str(p.get("obfs", "") or ""),
            obfs_password=str(p.get("obfs-password", "") or ""),
            alpn=str(alpn or ""),
            congestion=str(p.get("congestion-controller", "") or ""),
            udp_relay_mode=str(p.get("udp-relay-mode", "") or ""),
            source=source_name,
        ))
    return nodes


# ========== 解析: URI ==========

def _split_host_port(s):
    s = s.strip()
    if s.startswith("["):  # IPv6
        host, _, rest = s[1:].partition("]")
        return host, int(rest.lstrip(":"))
    host, _, port = s.rpartition(":")
    return host, int(port)


def _parse_generic(uri, scheme, node_type):
    rest = uri[len(scheme) + 3:]
    name = ""
    if "#" in rest:
        rest, name = rest.split("#", 1)
        name = unquote(name)
    params = {}
    if "?" in rest:
        rest, qs = rest.split("?", 1)
        params = {k: v[0] for k, v in parse_qs(qs).items()}
    if "@" not in rest:
        return None
    auth, hostport = rest.rsplit("@", 1)
    auth = unquote(auth)
    server, port = _split_host_port(hostport)
    security = params.get("security", "")
    node = new_node(
        type=node_type, server=server, port=port, name=name,
        network=params.get("type", "tcp").lower(),
        tls=security in ("tls", "reality"),
        sni=params.get("sni", ""),
        host=params.get("host", ""),
        path=unquote(params.get("path", "")),
        service_name=params.get("serviceName", ""),
        flow=params.get("flow", ""),
        fingerprint=params.get("fp", ""),
        reality_pbk=params.get("pbk", ""),
        reality_sid=params.get("sid", ""),
        skip_cert=params.get("allowInsecure", params.get("insecure", "")) in ("1", "true"),
        alpn=params.get("alpn", ""),
        obfs=params.get("obfs", ""),
        obfs_password=params.get("obfs-password", ""),
        congestion=params.get("congestion_control", ""),
        udp_relay_mode=params.get("udp_relay_mode", ""),
    )
    if node_type in ("vless", "tuic"):
        # tuic auth 可能是 uuid:password
        if ":" in auth and node_type == "tuic":
            node["uuid"], node["password"] = auth.split(":", 1)
        else:
            node["uuid"] = auth
    else:
        node["password"] = auth
    return node


def parse_vmess(uri):
    body = uri[8:].split("#")[0].split("?")[0]
    data = json.loads(b64decode_loose(body).decode("utf-8"))
    return new_node(
        type="vmess", server=str(data.get("add", "")),
        port=int(data.get("port", 0)), name=str(data.get("ps", "")),
        uuid=str(data.get("id", "")), cipher=str(data.get("scy", "auto") or "auto"),
        alter_id=int(data.get("aid", 0) or 0),
        network=str(data.get("net", "tcp") or "tcp").lower(),
        tls=data.get("tls", "") == "tls",
        sni=str(data.get("sni", "") or ""),
        host=str(data.get("host", "") or ""),
        path=str(data.get("path", "") or ""),
        skip_cert=str(data.get("allowInsecure", "")) in ("1", "true"),
    )


def parse_ss(uri):
    rest = uri[5:]
    name = ""
    if "#" in rest:
        rest, name = rest.split("#", 1)
        name = unquote(name)
    plugin = plugin_opts = ""
    if "?" in rest:
        rest, qs = rest.split("?", 1)
        params = {k: v[0] for k, v in parse_qs(qs).items()}
        raw_plugin = params.get("plugin", "")
        if ";" in raw_plugin:
            plugin, plugin_opts = raw_plugin.split(";", 1)
        else:
            plugin = raw_plugin
    if "@" in rest:
        userinfo, hostport = rest.rsplit("@", 1)
        try:
            decoded = b64decode_loose(userinfo).decode("utf-8")
            cipher, password = decoded.split(":", 1)
        except Exception:
            cipher, password = unquote(userinfo).split(":", 1)
    else:
        decoded = b64decode_loose(rest).decode("utf-8")
        userinfo, hostport = decoded.rsplit("@", 1)
        cipher, password = userinfo.split(":", 1)
    server, port = _split_host_port(hostport)
    return new_node(type="ss", server=server, port=port, name=name,
                    cipher=cipher, password=password,
                    plugin=plugin, plugin_opts=plugin_opts)


def parse_uri(uri, source_name=""):
    try:
        if uri.startswith("vmess://"):
            node = parse_vmess(uri)
        elif uri.startswith("vless://"):
            node = _parse_generic(uri, "vless", "vless")
        elif uri.startswith("trojan://"):
            node = _parse_generic(uri, "trojan", "trojan")
        elif uri.startswith("ss://"):
            node = parse_ss(uri)
        elif uri.startswith("hysteria2://"):
            node = _parse_generic(uri, "hysteria2", "hysteria2")
        elif uri.startswith("hy2://"):
            node = _parse_generic(uri, "hy2", "hysteria2")
        elif uri.startswith("tuic://"):
            node = _parse_generic(uri, "tuic", "tuic")
        elif uri.startswith("anytls://"):
            node = _parse_generic(uri, "anytls", "anytls")
        else:
            return None
    except Exception:
        return None
    if node:
        node["source"] = source_name
    return node


def parse_uri_lines(text, source_name=""):
    nodes = []
    for line in text.splitlines():
        line = line.strip()
        if re.match(r"^(vmess|vless|trojan|ss|hysteria2|hy2|tuic|anytls)://", line):
            node = parse_uri(line, source_name)
            if node:
                nodes.append(node)
    return nodes


def parse_base64_uri(text, source_name=""):
    try:
        decoded = b64decode_loose(text.strip()).decode("utf-8")
        nodes = parse_uri_lines(decoded, source_name)
        if nodes:
            return nodes
    except Exception:
        pass
    return parse_uri_lines(text, source_name)


# ========== 过滤与去重 ==========

def is_private_server(server):
    try:
        ip = ipaddress.ip_address(server)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified
    except ValueError:
        return server.lower() in ("localhost",) or server.endswith(".local")


def is_valid(node):
    if not node["server"] or not (0 < node["port"] < 65536):
        return False
    if is_private_server(node["server"]):
        return False
    t = node["type"]
    if t in ("vmess", "vless") and not node["uuid"]:
        return False
    if t in ("trojan", "hysteria2", "anytls") and not node["password"]:
        return False
    if t == "ss" and (not node["cipher"] or not node["password"]):
        return False
    if t == "tuic" and not node["uuid"]:
        return False
    # v2rayNG 禁止公网无TLS的VLESS; reality也算有安全层
    if t == "vless" and not node["tls"] and not node["reality_pbk"]:
        return False
    return True


def dedup_key(node):
    parts = [node["type"], node["server"].lower(), str(node["port"]),
             node["uuid"], node["password"], node["cipher"],
             node["network"], node["path"], node["host"], node["sni"],
             node["service_name"], node["reality_pbk"], node["reality_sid"], node["plugin"], str(node["plugin_opts"]), node["obfs"], node["obfs_password"], str(node["alpn"]), node["flow"], node["fingerprint"]]
    return hashlib.md5("|".join(parts).encode()).hexdigest()


def deduplicate(nodes):
    seen, result = set(), []
    for n in nodes:
        k = dedup_key(n)
        if k not in seen:
            seen.add(k)
            result.append(n)
    return result


# ========== TCP延迟测试 ==========

def tcp_latency(server, port, timeout=TCP_TIMEOUT):
    start = time.time()
    try:
        with socket.create_connection((server, int(port)), timeout=timeout):
            return int((time.time() - start) * 1000)
    except Exception:
        return None


def tcp_test_parallel(nodes):
    alive, done, total = [], 0, len(nodes)
    with ThreadPoolExecutor(max_workers=TCP_WORKERS) as ex:
        futures = {ex.submit(tcp_latency, n["server"], n["port"]): n for n in nodes}
        for fut in as_completed(futures):
            node = futures[fut]
            done += 1
            latency = fut.result()
            if latency is not None:
                node["latency"] = latency
                alive.append(node)
            if done % 500 == 0:
                print(f"  已测 {done}/{total}，存活 {len(alive)}")
    return alive


# ========== GeoIP ==========

def resolve_ip(server):
    try:
        ipaddress.ip_address(server)
        return server
    except ValueError:
        pass
    try:
        return socket.gethostbyname(server)
    except Exception:
        return None


def get_countries(servers):
    # 先把域名解析成IP, 再批量查
    server_ip = {}
    unique = list(set(servers))
    with ThreadPoolExecutor(max_workers=50) as ex:
        for server, ip in zip(unique, ex.map(resolve_ip, unique)):
            if ip:
                server_ip[server] = ip
    ip_country, ip_hosting = {}, {}
    ips = list(set(server_ip.values()))
    for i in range(0, len(ips), 100):
        batch = ips[i:i + 100]
        try:
            r = requests.post("http://ip-api.com/batch?fields=status,countryCode,hosting",
                              json=batch, timeout=15, headers=HEADERS)
            if r.status_code == 200:
                for ip, info in zip(batch, r.json()):
                    if isinstance(info, dict) and info.get("status") == "success":
                        ip_country[ip] = info.get("countryCode", "XX")
                        ip_hosting[ip] = bool(info.get("hosting", False))
        except Exception:
            pass
        time.sleep(0.5)
    return ({s: ip_country.get(ip, "XX") for s, ip in server_ip.items()},
            server_ip,
            {s: ip_hosting.get(ip) for s, ip in server_ip.items()})


# ========== 输出: URI ==========

def host_port(node):
    server = node["server"]
    if ":" in server and not server.startswith("["):
        server = f"[{server}]"
    return f"{server}:{node['port']}"


def node_to_uri(node):
    t, name = node["type"], quote(node["name"], safe="")
    hp = host_port(node)
    if t == "vmess":
        obj = {"v": "2", "ps": node["name"], "add": node["server"],
               "port": str(node["port"]), "id": node["uuid"],
               "aid": str(node["alter_id"]), "scy": node["cipher"] or "auto",
               "net": node["network"], "type": "none",
               "host": node["host"], "path": node["path"],
               "tls": "tls" if node["tls"] else "", "sni": node["sni"]}
        b64 = base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode()
        return f"vmess://{b64}#{name}"
    if t == "ss":
        userinfo = base64.urlsafe_b64encode(
            f"{node['cipher']}:{node['password']}".encode()).decode().rstrip("=")
        uri = f"ss://{userinfo}@{hp}"
        if node["plugin"]:
            plugin = node["plugin"] + (";" + node["plugin_opts"] if node["plugin_opts"] else "")
            uri += "?" + urlencode({"plugin": plugin})
        return f"{uri}#{name}"
    params = {}
    if t == "vless":
        auth = node["uuid"]
        if node["reality_pbk"]:
            params["security"] = "reality"
            params["pbk"] = node["reality_pbk"]
            if node["reality_sid"]:
                params["sid"] = node["reality_sid"]
        elif node["tls"]:
            params["security"] = "tls"
        if node["flow"]:
            params["flow"] = node["flow"]
        if node["fingerprint"]:
            params["fp"] = node["fingerprint"]
    elif t == "tuic":
        auth = node["uuid"] + (":" + quote(node["password"], safe="") if node["password"] else "")
        if node["congestion"]:
            params["congestion_control"] = node["congestion"]
        if node["udp_relay_mode"]:
            params["udp_relay_mode"] = node["udp_relay_mode"]
    else:
        auth = quote(node["password"], safe="")
    if t in ("vless", "trojan", "anytls"):
        if node["network"] and node["network"] != "tcp":
            params["type"] = node["network"]
        if node["network"] == "ws":
            if node["path"]:
                params["path"] = node["path"]
            if node["host"]:
                params["host"] = node["host"]
        if node["network"] == "grpc" and node["service_name"]:
            params["serviceName"] = node["service_name"]
    if node["sni"]:
        params["sni"] = node["sni"]
    if node["alpn"]:
        params["alpn"] = node["alpn"]
    if node["skip_cert"]:
        params["allowInsecure"] = "1"
    if t == "hysteria2":
        if node["obfs"]:
            params["obfs"] = node["obfs"]
            if node["obfs_password"]:
                params["obfs-password"] = node["obfs_password"]
        if node["skip_cert"]:
            params["insecure"] = "1"
            params.pop("allowInsecure", None)
    qs = ("?" + urlencode(params)) if params else ""
    scheme = "hysteria2" if t == "hysteria2" else t
    return f"{scheme}://{auth}@{hp}{qs}#{name}"


# ========== 输出: Clash ==========

def node_to_clash(node):
    t = node["type"]
    p = {"name": node["name"], "type": t, "server": node["server"],
         "port": node["port"], "udp": True}
    if t == "openvpn":
        p["proto"] = node.get("ovpn_proto") or "tcp"
        if node.get("ovpn_ca"):
            p["ca"] = node["ovpn_ca"]
        if node.get("ovpn_cert"):
            p["cert"] = node["ovpn_cert"]
        if node.get("ovpn_key"):
            p["key"] = node["ovpn_key"]
        if node.get("ovpn_cipher"):
            p["cipher"] = node["ovpn_cipher"]
        if node.get("ovpn_auth"):
            p["auth"] = node["ovpn_auth"]
    if t in ("vmess", "vless"):
        p["uuid"] = node["uuid"]
    if t == "vmess":
        p["alterId"] = node["alter_id"]
        cipher = str(node["cipher"] or "auto").lower()
        if cipher not in ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"):
            cipher = "auto"
        p["cipher"] = cipher
    if t in ("trojan", "ss", "hysteria2", "anytls"):
        p["password"] = node["password"]
    if t == "ss":
        p["cipher"] = node["cipher"]
        if node["plugin"]:
            p["plugin"] = node["plugin"]
            opts = {}
            for part in node["plugin_opts"].split(";"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    opts[k] = v
                elif part:
                    opts[part] = True
            if opts:
                p["plugin-opts"] = opts
    if t == "tuic":
        p["uuid"] = node["uuid"]
        if node["password"]:
            p["password"] = node["password"]
        if node["congestion"]:
            p["congestion-controller"] = node["congestion"]
        if node["udp_relay_mode"]:
            p["udp-relay-mode"] = node["udp_relay_mode"]
    if t in ("vmess", "vless", "trojan"):
        if node["network"] and node["network"] != "tcp":
            p["network"] = node["network"]
        if node["network"] == "ws":
            ws = {}
            if node["path"]:
                ws["path"] = node["path"]
            if node["host"]:
                ws["headers"] = {"Host": node["host"]}
            if ws:
                p["ws-opts"] = ws
        if node["network"] == "grpc" and node["service_name"]:
            p["grpc-opts"] = {"grpc-service-name": node["service_name"]}
    if t in ("vmess", "vless", "trojan", "anytls"):
        if node["tls"] or node["reality_pbk"]:
            p["tls"] = True
        if node["sni"]:
            p["servername"] = node["sni"]
    if t == "vless":
        if node["flow"]:
            p["flow"] = node["flow"]
        if node["fingerprint"]:
            p["client-fingerprint"] = node["fingerprint"]
        if node["reality_pbk"]:
            p["reality-opts"] = {"public-key": node["reality_pbk"],
                                 "short-id": node["reality_sid"]}
    if t in ("hysteria2", "tuic", "anytls"):
        if node["sni"]:
            p["sni"] = node["sni"]
    if t == "hysteria2" and node["obfs"]:
        p["obfs"] = node["obfs"]
        if node["obfs_password"]:
            p["obfs-password"] = node["obfs_password"]
    if node["alpn"]:
        p["alpn"] = node["alpn"].split(",")
    if node["skip_cert"]:
        p["skip-cert-verify"] = True
    return p


def build_clash_yaml(nodes):
    proxies = [node_to_clash(n) for n in nodes]
    names = [n["name"] for n in nodes]
    total = len(nodes)
    residential = [n["name"] for n in nodes if n.get("ip_type") == "家宽"]
    datacenter = [n["name"] for n in nodes if n.get("ip_type") == "机房"]
    unknown = [n["name"] for n in nodes if n.get("ip_type") not in ("家宽", "机房")]

    # 地区分组平铺: 点地区类目直接看到该地区全部节点
    by_country = {}
    for n in nodes:
        by_country.setdefault(n.get("country", "XX"), []).append(n["name"])
    region_groups = []
    for cc, group_names in sorted(by_country.items(), key=lambda x: -len(x[1])):
        gname = f"{flag_of(cc)} {COUNTRY_NAMES.get(cc, cc)} ({len(group_names)})"
        # 地区内自动切换: 只在本地区节点里挨个试, 不混入全部节点池
        region_groups.append({"name": gname, "type": "fallback",
                              "proxies": group_names,
                              "url": "http://www.gstatic.com/generate_204",
                              "interval": 60})

    # 节点选择必须引用地区组: 规则 MATCH 只指向节点选择,
    # 地区组不嵌进来就是孤儿组, 在客户端点地区类目流量也不会走该地区
    main_options = [f"🌐 全部节点 ({total})",
                    f"🏠 家宽节点 ({len(residential)})",
                    f"🏢 机房节点 ({len(datacenter)})"]
    if unknown:
        main_options.append(f"❓ 未知类型 ({len(unknown)})")
    main_options += [g["name"] for g in region_groups]
    main_options.append("DIRECT")
    groups = [
        {"name": "🚀 节点选择", "type": "select",
         "proxies": main_options},
        # 全部节点做成自动测速组: 点它一次测完全部节点延迟,
        # 之后去各地区分组里延迟已经有了, 不用逐个地区测
        {"name": f"🌐 全部节点 ({total})", "type": "url-test", "proxies": names,
         "url": "http://www.gstatic.com/generate_204",
         "interval": 300, "tolerance": 50},
        {"name": f"🏠 家宽节点 ({len(residential)})", "type": "fallback",
         "proxies": residential or names,
         "url": "http://www.gstatic.com/generate_204", "interval": 60},
        {"name": f"🏢 机房节点 ({len(datacenter)})", "type": "fallback",
         "proxies": datacenter or names,
         "url": "http://www.gstatic.com/generate_204", "interval": 60},
    ]
    if unknown:
        groups.append({"name": f"❓ 未知类型 ({len(unknown)})", "type": "select",
                       "proxies": unknown})
    groups += region_groups

    config = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": True,
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": ["GEOIP,CN,DIRECT", "MATCH,🚀 节点选择"],
    }
    return yaml.safe_dump(config, allow_unicode=True, sort_keys=False)


# ========== 主流程 ==========

def main():
    print("=" * 60)
    print(f"节点聚合器 v2 - {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print("=" * 60)

    all_nodes, source_ok = [], 0
    for i, source in enumerate(SOURCES, 1):
        print(f"\n[{i}/{len(SOURCES)}] 抓取 {source['name']}...")
        text = fetch_source(source)
        if not text:
            continue
        fmt = source["format"]
        if fmt == "vpngate":
            nodes = parse_vpngate(text, source["name"])
        elif fmt == "clash":
            nodes = parse_clash_yaml(text, source["name"])
        elif fmt == "base64_uri":
            nodes = parse_base64_uri(text, source["name"])
        else:
            nodes = parse_uri_lines(text, source["name"])
        print(f"  解析到 {len(nodes)} 个节点")
        if nodes:
            source_ok += 1
        all_nodes.extend(nodes)

    print(f"\n总共解析到 {len(all_nodes)} 个节点, 成功源 {source_ok}/{len(SOURCES)}")
    valid = [n for n in all_nodes if is_valid(n)]
    print(f"过滤无效后 {len(valid)} 个 (移除 {len(all_nodes) - len(valid)})")
    unique = deduplicate(valid)
    print(f"去重后 {len(unique)} 个")
    if not unique:
        print("[!] 没有可用节点, 保留旧文件退出")
        return

    if os.environ.get("SKIP_TCP") == "1":
        alive = unique
        print("\nSKIP_TCP=1, 跳过测速")
    else:
        tcp_nodes = [n for n in unique if n["type"] not in UDP_TYPES]
        udp_nodes = [n for n in unique if n["type"] in UDP_TYPES]
        print(f"\nTCP测速 {len(tcp_nodes)} 个 (超时{TCP_TIMEOUT}s 并发{TCP_WORKERS}), "
              f"UDP协议 {len(udp_nodes)} 个不测TCP直接保留")
        alive = tcp_test_parallel(tcp_nodes) + udp_nodes
        print(f"存活 {len(alive)}/{len(unique)}")
    if not alive:
        print("[!] 没有存活节点, 保留旧文件退出")
        return

    print("\nGeoIP地区识别中...")
    countries, server_ip, server_hosting = get_countries([n["server"] for n in alive])
    for n in alive:
        n["country"] = countries.get(n["server"], "XX")
        n["resolved_ip"] = server_ip.get(n["server"], "")
        hosting = server_hosting.get(n["server"])
        n["ip_type"] = "机房" if hosting else ("家宽" if hosting is False else "未知")

    # 国内节点不要: 规则 GEOIP,CN 本就直连, 留着会被自动测速选成最快
    alive = [n for n in alive if n["country"] != "CN"]
    # 按延迟排序(UDP未测的排后面), 再按解析IP去重: 同一IP只留延迟最低的一个
    alive.sort(key=lambda n: (n["latency"] is None, n["latency"] or 9999))
    seen_ip, selected = set(), []
    for n in alive:
        key = n["resolved_ip"] or n["server"].lower()
        if key in seen_ip:
            continue
        seen_ip.add(key)
        selected.append(n)
    print(f"IP去重后输出 {len(selected)} 个 (同IP移除 {len(alive) - len(selected)} 个, 不设地区/总数限量)")

    # 防劣化: 输出比上次少一半以上则保留旧文件
    try:
        with open("stats.json", encoding="utf-8") as f:
            prev = json.load(f).get("output_count", 0)
    except Exception:
        prev = 0
    if prev > 100 and len(selected) < prev * 0.5 and os.environ.get("SKIP_TCP") != "1":
        print(f"[!] 本次输出 {len(selected)} 不足上次 {prev} 的一半, 疑似源故障, 保留旧文件退出")
        return

    # 改名: 旗帜 地区-序号, 同地区内按延迟编号
    counters = {}
    by_region = {}
    for n in selected:
        cc = n["country"]
        counters[cc] = counters.get(cc, 0) + 1
        flag = flag_of(cc)
        region = COUNTRY_NAMES.get(cc, cc)
        n["name"] = f"{flag} {region}-{counters[cc]:02d}·{n.get('ip_type', '未知')}"
        by_region[cc] = by_region.get(cc, 0) + 1
    for cc, cnt in sorted(by_region.items(), key=lambda x: -x[1]):
        print(f"  {flag_of(cc)} {COUNTRY_NAMES.get(cc, cc)} ({cc}): {cnt}")

    uris = [u for u in (node_to_uri(n) for n in selected if n["type"] != "openvpn") if u]
    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(uris) + "\n")
    with open("sub-base64.txt", "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(uris).encode()).decode())
    with open("clash.yaml", "w", encoding="utf-8") as f:
        f.write(build_clash_yaml(selected))
    stats = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "total_sources": len(SOURCES),
        "sources_ok": source_ok,
        "total_parsed": len(all_nodes),
        "after_filter": len(valid),
        "after_dedup": len(unique),
        "after_test": len(alive),
        "output_count": len(selected),
        "by_region": dict(sorted(by_region.items(), key=lambda x: -x[1])),
        "by_kind": {k: sum(1 for n in selected if n.get("ip_type") == k) for k in ("家宽", "机房", "未知")},
        "udp_count": sum(1 for n in selected if n["type"] in UDP_TYPES),
        "openvpn_count": sum(1 for n in selected if n["type"] == "openvpn"),
    }
    with open("stats.json", "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    print("\n已写入 sub.txt / sub-base64.txt / clash.yaml / stats.json")
    print("完成!")


if __name__ == "__main__":
    main()
