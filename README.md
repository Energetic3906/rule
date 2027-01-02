## rules/

仓库所有自动化构建产物均统一放在 `rules/` 目录下（通用语法兼容 Surge / Mihomo，另提供部分 `.mrs` 二进制版）。

| 文件 | 说明 |
| :--- | :--- |
| `rules/Reject_Drop.list` | 高频遥测（`REJECT-DROP`） |
| `rules/Reject_NoDrop.list` | PCDN 域名（`REJECT-NO-DROP`） |
| `rules/Reject.list` / `Reject.mrs` | 纯域名去广告 |
| `rules/Reject_Rules.list` | 关键词 / 通配符 / 进程 / IP(`no-resolve`) |
| `rules/Reject_IP.list` | 恶意 IP / ASN（置底） |
| `rules/Apple.list` | 苹果全量规则（含 CDN、CN、Apple Intelligence、IP `no-resolve`） |
| `rules/Apple_AI.list` | Apple Intelligence（可选覆盖） |
| `rules/Apple_CN.list` | 云上贵州及国区地图（可选覆盖） |
| `rules/AI.list` | 主流 AI 服务规则（含 ChatGPT Voice IP 与 ASN `no-resolve`） |
| `rules/Lan.list` | 路由器及局域网保留域名 |
| `rules/Lan_IP.list` / `Lan_IP.mrs` | 私有与保留 IP（不含 `198.18.0.0/15`） |
| `rules/CN-ip-cidr.mrs` / `Country.mmdb` | 中国大陆 IPv4/IPv6（附 `all_cn.txt` / `all_cn_ipv6.txt`） |
| `rules/geosite.list` / `geosite.mrs` | 中国大陆域名（仅用于 DNS 分流） |
| `rules/adblock.yaml` | 由 `adblock.list` 自动同步生成 |

根目录下的 `adblock.list`、`white.list`、`fake-ip-filter.list` 等为手工维护源；构建时自动合并 `adblock.list`、扣减 `white.list`。

## 使用参考

### Surge

```ini
# 非 IP 规则
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_Drop.list,REJECT-DROP,pre-matching
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_NoDrop.list,REJECT-NO-DROP,pre-matching
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject.list,REJECT,pre-matching
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_Rules.list,REJECT,extended-matching

# AI & Apple
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/AI.list,AI
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Apple.list,Apple

# LAN
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Lan.list,DIRECT

# IP 规则
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_IP.list,REJECT-DROP
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Lan_IP.list,DIRECT
```

### Mihomo

- 纯域名/IP 优先使用 `.mrs`：`rules/Reject.mrs`、`rules/Lan_IP.mrs`、`rules/geosite.mrs`、`rules/CN-ip-cidr.mrs`。
- 其余规则直接使用 `rules/*.list`（`behavior: classical, format: text`）。

## 上游与协议

- [`SukkaW/Surge`](https://github.com/SukkaW/Surge)（AGPL-3.0）
- [`misakaio/chnroutes2`](https://github.com/misakaio/chnroutes2)（CC BY-SA 2.0）
- [`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip)（MIT）
- [`felixonmars/dnsmasq-china-list`](https://github.com/felixonmars/dnsmasq-china-list)（WTFPL）
