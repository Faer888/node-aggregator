# node-aggregator

免费节点聚合器：每小时自动抓取多个公开免费节点源，去重、测活、按地区与 IP 类型（家宽/机房）分类，生成可直接导入客户端的订阅文件。

## 订阅地址

FlClash / Clash Meta 用 clash.yaml，v2rayNG / v2rayN 用 sub-base64.txt，明文 URI 列表用 sub.txt。以下地址任选一个能打开的：

原始地址：
- https://raw.githubusercontent.com/Faer888/node-aggregator/main/clash.yaml
- https://raw.githubusercontent.com/Faer888/node-aggregator/main/sub-base64.txt
- https://raw.githubusercontent.com/Faer888/node-aggregator/main/sub.txt

GitHub Pages：
- https://faer888.github.io/node-aggregator/clash.yaml
- https://faer888.github.io/node-aggregator/sub-base64.txt
- https://faer888.github.io/node-aggregator/sub.txt

镜像（jsDelivr，四个域名任选，路径相同）：
- https://cdn.jsdelivr.net/gh/Faer888/node-aggregator@main/clash.yaml
- https://gcore.jsdelivr.net/gh/Faer888/node-aggregator@main/clash.yaml
- https://testingcf.jsdelivr.net/gh/Faer888/node-aggregator@main/clash.yaml
- https://fastly.jsdelivr.net/gh/Faer888/node-aggregator@main/clash.yaml

v2rayNG 镜像示例：https://gcore.jsdelivr.net/gh/Faer888/node-aggregator@main/sub-base64.txt

注：raw.githubusercontent.com、cdn.jsdelivr.net、github.io 在部分网络会被重置；jsDelivr 镜像有缓存，节点更新可能延迟，工作流每次运行后会自动清缓存。

## 功能

- 聚合 16 个公开源，支持 Clash YAML、base64 URI、明文 URI 三种格式
- 支持 ss / vmess / vless / trojan / hysteria2 / tuic / anytls，保全 ws、grpc、reality、flow、SNI 等参数
- 两道去重：完整凭证去重 + 解析 IP 去重（同 IP 只留延迟最低的一个），不设地区与总数上限
- TCP 并发测活（80 并发、3 秒超时），UDP 协议节点直接保留
- GeoIP 分类：按国家分地区，按 hosting 标记分家宽 / 机房 / 未知
- 防劣化：本批输出不足上批一半时保留旧文件，不覆盖订阅
- 每小时由 GitHub Actions 自动运行并提交，GitHub Pages 同步发布

## Clash 分组说明

导入 FlClash / Clash Meta 后，类目平铺、名称带节点数：

- 🌐 全部节点 (N)：自动测速组，点一次测全部节点延迟，之后各地区延迟已显示，不用逐个地区测
- 🏠 家宽节点 (N) / 🏢 机房节点 (N)：先在本类内自动切换，全挂切全部节点池
- 各地区组（如 🇺🇸 美国 (N)）：先在本地区节点内自动切换，本地区全挂才切全部节点池其他节点
- 节点名格式：`旗帜 地区-序号·家宽/机房`，如 `🇺🇸 美国-01·家宽`

## 怎么运行

全自动，无需手动处理：

1. GitHub Actions 每小时整点触发 `Update Nodes` 工作流（也可手动触发）
2. `aggregate.py` 抓取各源 → 解析 → 过滤无效（空凭证、私网地址、无 TLS 的 VLESS）→ 凭证去重
3. TCP 测活 → GeoIP 查地区与家宽/机房 → IP 去重 → 改名
4. 生成 `sub.txt`、`sub-base64.txt`、`clash.yaml`、`stats.json` 并自动提交
5. GitHub Pages 发布最新文件，客户端订阅自动更新到最新一批

本地手动运行：

```bash
pip install requests pyyaml
python aggregate.py
```

## 数据来源（致谢）

本项目节点数据来自以下公开仓库，感谢原作者的分享：

- Pawdroid/Free-servers：https://github.com/Pawdroid/Free-servers
- ermaozi/get_subscribe：https://github.com/ermaozi/get_subscribe
- ripaojiedian/freenode：https://github.com/ripaojiedian/freenode
- snakem982/proxypool：https://github.com/snakem982/proxypool
- haiwanai/free-nodes：https://github.com/haiwanai/free-nodes
- passionsu-su/free-nodes：https://github.com/passionsu-su/free-nodes
- Au1rxx/free-vpn-subscriptions：https://github.com/Au1rxx/free-vpn-subscriptions
- sunmiao4458/free-proxy-airport：https://github.com/sunmiao4458/free-proxy-airport
- MustafaBaqer/VestraNet-Nodes：https://github.com/MustafaBaqer/VestraNet-Nodes
- lemonnova/free-clash-nodes：https://github.com/lemonnova/free-clash-nodes
- Komeiji6/Clash-config：https://github.com/Komeiji6/Clash-config
- passionsu-su/free-nodes-cn：https://github.com/passionsu-su/free-nodes
- clash-sub-4bu：https://clash-sub-4bu.pages.dev/
- fuzhang.net：https://fuzhang.net/proxy/clash.yaml
- free-nodes/v2rayfree：https://github.com/free-nodes/v2rayfree
- VPNGate：https://www.vpngate.net/

## 免责声明

- 节点为公开免费节点，流量经过第三方服务器，只建议作备用线路，不要登录重要账号、不要传输敏感信息
- 测活在 GitHub 美国机房执行，存活与延迟排序不代表本地实际可用情况，以客户端本地测速为准
- 家宽/机房分类基于 ip-api 的 hosting 标记，非百分百准确，仅作筛选参考
- 本项目仅供学习交流，使用后果自负
