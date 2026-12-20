#!/usr/bin/env python3
"""
节点聚合器
抓取9个公开免费节点源 → 去重 → TCP测速 → GeoIP地区识别 → 输出V2rayN订阅格式

依赖: pip install requests pyyaml
"""

import requests
import yaml
import base64
import socket
import re
import json
import os
import time
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

# ========== 配置 ==========

SOURCES = [
    {"name": "Pawdroid/Free-servers", "url": "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub", "format": "base64_uri"},
    {"name": "ermaozi/get_subscribe", "url": "https://blog.ermao.net/sub/clash/ermao.net", "format": "clash"},
    {"name": "ripaojiedian/freenode", "url": "https://raw.githubusercontent.com/ripaojiedian/freenode/main/clash", "format": "clash"},
    {"name": "snakem982/proxypool", "url": "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta-2.yaml", "format": "clash"},
    {"name": "haiwanai/free-nodes", "url": "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.yaml", "format": "clash"},
    {"name": "passionsu-su/free-nodes", "url": "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/clash/all.yaml", "format": "clash"},
    {"name": "Au1rxx/free-vpn-subscriptions", "url": "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/clash.yaml", "format": "clash"},
    {"name": "sunmiao4458/free-proxy-airport", "url": "https://sunmiao4458.github.io/free-proxy-airport/clash.yaml", "format": "clash"},
    {"name": "MustafaBaqer/VestraNet-Nodes", "url": "https://raw.githubusercontent.com/MustafaBaqer/VestraNet-Nodes/main/subscriptions/mix-normal.txt", "format": "uri_lines"},
]

TCP_TIMEOUT = 3
TCP_WORKERS = 50

COUNTRY_NAMES = {
    "US": "美国", "HK": "香港", "JP": "日本", "SG": "新加坡", "KR": "韩国",
    "TW": "台湾", "GB": "英国", "DE": "德国", "FR": "法国", "NL": "荷兰",
    "CA": "加拿大", "AU": "澳大利亚", "IN": "印度", "RU": "俄罗斯", "BR": "巴西",
    "IT": "意大利", "ES": "西班牙", "SE": "瑞典", "CH": "瑞士", "NO": "挪威",
    "FI": "芬兰", "DK": "丹麦", "PL": "波兰", "CZ": "捷克", "RO": "罗马尼亚",
    "BG": "保加利亚", "HU": "匈牙利", "AT": "奥地利", "BE": "比利时", "IE": "爱尔兰",
    "PT": "葡萄牙", "GR": "希腊", "TR": "土耳其", "UA": "乌克兰", "IL": "以色列",
    "AE": "阿联酋", "ZA": "南非", "MX": "墨西哥", "AR": "阿根廷", "TH": "泰国",
    "VN": "越南", "MY": "马来西亚", "ID": "印尼", "PH": "菲律宾", "NZ": "新西兰",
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
}


# ========== 抓取 ==========

def fetch_source(source):
    """抓取一个源，返回原始文本"""
    try:
        r = requests.get(source["url"], timeout=15)
        r.raise_for_status()
        return r.text
    except Exception as e:
        print(f"  [!] 抓取 {source['name']} 失败: {e}")
        return None


# ========== 解析 ==========

def parse_clash_yaml(text):
    """解析Clash YAML，返回节点列表"""
    try:
        data = yaml.safe_load(text)
    except:
        return []

    nodes = []
    if not isinstance(data, dict):
        return []

    proxies = data.get("proxies", [])
    if not proxies:
        return []

    for p in proxies:
        if not isinstance(p, dict):
            continue
        node_type = p.get("type", "")
        server = p.get("server", "")
        port = p.get("port", 0)
        if not server or not port:
            continue
        nodes.append({
            "type": node_type,
            "server": server,
            "port": int(port) if port else 0,
            "name": p.get("name", f"{node_type}-{server}:{port}"),
            "raw": p,
        })

    return nodes


def parse_base64_uri(text):
    """解析base64编码的URI链接列表"""
    try:
        decoded = base64.b64decode(text.strip()).decode("utf-8")
        return parse_uri_lines(decoded)
    except:
        return parse_uri_lines(text)


def parse_uri_lines(text):
    """解析明文URI链接列表"""
    nodes = []
    for line in text.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        if not re.match(r'^(vmess|vless|trojan|ss|ssr|hysteria2|hy2|tuic|anytls)://', line):
            continue
        node = parse_uri(line)
        if node:
            nodes.append(node)
    return nodes


def parse_uri(uri):
    """解析单个URI链接"""
    try:
        if uri.startswith("vmess://"):
            return parse_vmess(uri)
        elif uri.startswith("vless://"):
            return parse_vless(uri)
        elif uri.startswith("trojan://"):
            return parse_trojan(uri)
        elif uri.startswith("ss://"):
            return parse_ss(uri)
        elif uri.startswith("hysteria2://") or uri.startswith("hy2://"):
            return parse_hy2(uri)
        elif uri.startswith("tuic://"):
            return parse_tuic(uri)
        return None
    except:
        return None


def _extract_name(uri):
    """从URI中提取节点名"""
    if "#" in uri:
        return uri.rsplit("#", 1)[1]
    return ""


def parse_vmess(uri):
    b64 = uri[8:].split("#")[0].split("?")[0]
    b64 += "=" * (4 - len(b64) % 4) if len(b64) % 4 else ""
    json_str = base64.b64decode(b64).decode("utf-8")
    data = json.loads(json_str)
    name = _extract_name(uri) or f"vmess-{data.get('add', '')}"
    return {"type": "vmess", "server": data.get("add", ""),
            "port": int(data.get("port", 0)), "name": name, "uri": uri}


def parse_vless(uri):
    rest = uri[8:]
    uuid, rest2 = rest.split("@", 1)
    server_port = rest2.split("?")[0].split("#")[0]
    server, port = server_port.rsplit(":", 1)
    name = _extract_name(uri) or f"vless-{server}:{port}"
    return {"type": "vless", "server": server,
            "port": int(port), "name": name, "uri": uri}


def parse_trojan(uri):
    rest = uri[8:]
    password, rest2 = rest.split("@", 1)
    server_port = rest2.split("?")[0].split("#")[0]
    server, port = server_port.rsplit(":", 1)
    name = _extract_name(uri) or f"trojan-{server}:{port}"
    return {"type": "trojan", "server": server,
            "port": int(port), "name": name, "uri": uri}


def parse_ss(uri):
    rest = uri[3:]
    name = _extract_name(uri) or f"ss-{rest[:15]}"
    if "@" in rest.split("#")[0]:
        b64_part, server_port = rest.split("@", 1)
        server_port = server_port.split("?")[0].split("#")[0]
        server, port = server_port.rsplit(":", 1)
    else:
        b64_str = rest.split("#")[0].split("?")[0]
        b64_str += "=" * (4 - len(b64_str) % 4) if len(b64_str) % 4 else ""
        decoded = base64.b64decode(b64_str).decode("utf-8")
        if "@" not in decoded:
            return None
        server_port = decoded.split("@")[1]
        server, port = server_port.rsplit(":", 1)
    return {"type": "ss", "server": server,
            "port": int(port), "name": name, "uri": uri}


def parse_hy2(uri):
    prefix = "hysteria2://" if uri.startswith("hysteria2://") else "hy2://"
    rest = uri[len(prefix):]
    auth, rest2 = rest.split("@", 1)
    server_port = rest2.split("?")[0].split("#")[0]
    server, port = server_port.rsplit(":", 1)
    name = _extract_name(uri) or f"hy2-{server}:{port}"
    return {"type": "hysteria2", "server": server,
            "port": int(port), "name": name, "uri": uri}


def parse_tuic(uri):
    rest = uri[7:]
    auth, rest2 = rest.split("@", 1)
    server_port = rest2.split("?")[0].split("#")[0]
    server, port = server_port.rsplit(":", 1)
    name = _extract_name(uri) or f"tuic-{server}:{port}"
    return {"type": "tuic", "server": server,
            "port": int(port), "name": name, "uri": uri}


def clash_node_to_uri(node):
    """将Clash YAML节点转换为URI链接（仅处理常见类型）"""
    p = node["raw"]
    t = node["type"]
    s = node["server"]
    port = node["port"]
    name = node["name"]

    if t == "vmess":
        obj = {
            "v": "2", "ps": name, "add": s, "port": str(port),
            "id": p.get("uuid", ""), "aid": str(p.get("alterId", 0)),
            "net": p.get("network", "tcp"), "type": p.get("headerType", "none"),
            "host": p.get("host", ""), "path": p.get("path", ""),
            "tls": "tls" if p.get("tls", False) else "",
        }
        b64 = base64.b64encode(json.dumps(obj).encode()).decode()
        return f"vmess://{b64}#{name}"

    elif t == "vless":
        uuid = p.get("uuid", "")
        params = []
        if p.get("tls", False):
            params.append("security=tls")
            if p.get("servername"):
                params.append(f"sni={p['servername']}")
        if p.get("network") == "ws":
            params.append("type=ws")
            if p.get("path"):
                params.append(f"path={p['path']}")
            if p.get("host"):
                params.append(f"host={p['host']}")
        param_str = "&".join(params)
        return f"vless://{uuid}@{s}:{port}?{param_str}#{name}"

    elif t == "trojan":
        password = p.get("password", "")
        params = []
        if p.get("tls", False):
            params.append("security=tls")
            if p.get("servername"):
                params.append(f"sni={p['servername']}")
        if p.get("network") == "ws":
            params.append("type=ws")
            if p.get("path"):
                params.append(f"path={p['path']}")
        param_str = "&".join(params)
        return f"trojan://{password}@{s}:{port}?{param_str}#{name}"

    elif t == "ss":
        method = p.get("cipher", "aes-256-gcm")
        password = p.get("password", "")
        userinfo = f"{method}:{password}"
        b64 = base64.b64encode(userinfo.encode()).decode()
        return f"ss://{b64}@{s}:{port}#{name}"

    elif t == "hysteria2":
        password = p.get("password", "")
        params = []
        if p.get("sni"):
            params.append(f"sni={p['sni']}")
        param_str = "&".join(params)
        return f"hysteria2://{password}@{s}:{port}?{param_str}#{name}"

    return None


# ========== 去重 ==========

def deduplicate(nodes):
    """按 server:port:type 去重"""
    seen = set()
    result = []
    for n in nodes:
        key = f"{n['server']}:{n['port']}:{n['type']}"
        if key not in seen:
            seen.add(key)
            result.append(n)
    return result


# ========== TCP测速 ==========

def tcp_test(server, port, timeout=TCP_TIMEOUT):
    """TCP连接测试"""
    try:
        socket.create_connection((server, int(port)), timeout=timeout)
        return True
    except:
        return False


def tcp_test_parallel(nodes, max_workers=TCP_WORKERS):
    """并行TCP测速"""
    alive = []
    total = len(nodes)
    done = 0
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_node = {
            executor.submit(tcp_test, n["server"], n["port"]): n
            for n in nodes
        }
        for future in as_completed(future_to_node):
            node = future_to_node[future]
            done += 1
            if future.result():
                alive.append(node)
            if done % 200 == 0:
                print(f"  已测 {done}/{total}，存活 {len(alive)}")
    return alive


# ========== GeoIP ==========

def is_private_ip(ip):
    """判断是否内网IP"""
    return (ip.startswith("127.") or ip.startswith("10.") or
            ip.startswith("192.168.") or
            ip.startswith("172."))


def get_countries_batch(ip_list):
    """批量查询IP归属地（使用免费 ip-api.com，HTTP only）"""
    results = {}
    batch_size = 100
    unique_ips = list(set(ip_list))
    print(f"  唯一IP数: {len(unique_ips)}")

    for i in range(0, len(unique_ips), batch_size):
        batch = unique_ips[i:i + batch_size]
        try:
            r = requests.post(
                "http://ip-api.com/batch?fields=status,countryCode",
                json=batch,
                timeout=15,
                headers={"Accept": "application/json"}
            )
            if r.status_code == 200:
                data = r.json()
                for ip, info in zip(batch, data):
                    if isinstance(info, dict) and info.get("status") == "success":
                        results[ip] = info.get("countryCode", "XX")
                    else:
                        results[ip] = "XX"
            else:
                for ip in batch:
                    results[ip] = "XX"
        except:
            for ip in batch:
                results[ip] = "XX"

    # 内网IP标记为LOCAL
    for ip in unique_ips:
        if is_private_ip(ip):
            results[ip] = "LOCAL"

    return results


# ========== 输出 ==========

def format_region_name(country_code, original_name, counter):
    """生成带地区前缀的节点名"""
    flag = COUNTRY_FLAGS.get(country_code, "🌍")
    region_name = COUNTRY_NAMES.get(country_code, country_code)
    # 清理原始名称中的特殊字符，保留中英文和常见符号
    clean_name = re.sub(r'[^\w\u4e00-\u9fff\-\.]', '', original_name)[:25]
    if not clean_name:
        clean_name = f"node{counter}"
    return f"{flag} {region_name}-{counter}-{clean_name}"


def main():
    print("=" * 60)
    print(f"节点聚合器 - {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print("=" * 60)

    # 1. 抓取并解析
    all_nodes = []
    for i, source in enumerate(SOURCES, 1):
        print(f"\n[{i}/{len(SOURCES)}] 抓取 {source['name']}...")
        text = fetch_source(source)
        if not text:
            continue

        fmt = source["format"]
        if fmt == "clash":
            nodes = parse_clash_yaml(text)
        elif fmt == "base64_uri":
            nodes = parse_base64_uri(text)
        elif fmt == "uri_lines":
            nodes = parse_uri_lines(text)
        else:
            nodes = []

        print(f"  解析到 {len(nodes)} 个节点")
        all_nodes.extend(nodes)

    print(f"\n总共解析到 {len(all_nodes)} 个节点")

    # 2. 去重
    print("\n去重中...")
    unique_nodes = deduplicate(all_nodes)
    print(f"去重后 {len(unique_nodes)} 个节点"
          f"（移除 {len(all_nodes) - len(unique_nodes)} 个重复）")

    if not unique_nodes:
        print("[!] 没有可用节点，退出")
        return

    # 3. TCP测速
    print(f"\nTCP测速中（超时 {TCP_TIMEOUT}s，并发 {TCP_WORKERS}）...")
    alive_nodes = tcp_test_parallel(unique_nodes)
    print(f"测速完成：{len(alive_nodes)}/{len(unique_nodes)} 存活")

    if not alive_nodes:
        print("[!] 没有存活节点，退出")
        return

    # 4. GeoIP地区识别
    print("\nGeoIP地区识别中...")
    ip_list = [n["server"] for n in alive_nodes]
    ip_country = get_countries_batch(ip_list)

    region_nodes = {}
    for node in alive_nodes:
        cc = ip_country.get(node["server"], "XX")
        if cc not in region_nodes:
            region_nodes[cc] = []
        region_nodes[cc].append(node)

    for cc, nodes in sorted(region_nodes.items(), key=lambda x: -len(x[1])):
        region_name = COUNTRY_NAMES.get(cc, cc)
        flag = COUNTRY_FLAGS.get(cc, "🌍")
        print(f"  {flag} {region_name} ({cc}): {len(nodes)} 个节点")

    # 5. 生成V2rayN格式输出
    print("\n生成V2rayN订阅格式...")

    region_counters = {}
    output_lines = []

    # 按地区节点数从多到少排序
    for cc in sorted(region_nodes.keys(), key=lambda c: -len(region_nodes[c])):
        nodes = region_nodes[cc]
        region_counters[cc] = 0
        for node in nodes:
            region_counters[cc] += 1
            new_name = format_region_name(cc, node["name"], region_counters[cc])

            # 获取URI
            if "uri" in node and node.get("uri"):
                uri = node["uri"]
                # 替换节点名
                if "#" in uri:
                    uri = uri.split("#")[0] + "#" + new_name
                else:
                    uri += "#" + new_name
            else:
                uri = clash_node_to_uri({**node, "name": new_name})
                if not uri:
                    continue

            output_lines.append(uri)

    print(f"输出 {len(output_lines)} 个节点")

    # 6. 写入文件
    # 明文版本
    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(output_lines))
    print("明文订阅已写入: sub.txt")

    # base64版本
    b64_content = base64.b64encode(
        "\n".join(output_lines).encode("utf-8")
    ).decode("ascii")
    with open("sub-base64.txt", "w", encoding="utf-8") as f:
        f.write(b64_content)
    print("Base64订阅已写入: sub-base64.txt")

    # 统计信息
    stats = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "total_sources": len(SOURCES),
        "total_parsed": len(all_nodes),
        "after_dedup": len(unique_nodes),
        "after_test": len(alive_nodes),
        "output_count": len(output_lines),
        "by_region": {
            cc: len(nodes) for cc, nodes in
            sorted(region_nodes.items(), key=lambda x: -len(x[1]))
        },
    }
    with open("stats.json", "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    print("统计信息已写入: stats.json")

    print("\n" + "=" * 60)
    print("完成！")
    print("=" * 60)


if __name__ == "__main__":
    main()
