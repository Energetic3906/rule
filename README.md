## Country.mmdb / CN-ip-cidr.mrs

只包含 CN。

数据来源：
- IPv4：`gaoyifan/china-operator-ip`、`misakaio/chnroutes2`
- IPv6：`gaoyifan/china-operator-ip`

封装格式：`mmdb`、`mrs`、`txt`

## geosite

仅包含中国大陆（CN）域名，只能用于 DNS 分流，不能用来代理分流。

数据来源：
- [`felixonmars/dnsmasq-china-list`](https://github.com/felixonmars/dnsmasq-china-list)

筛选与排序：
- 使用 Cisco Umbrella Top 1M 域名列表筛选并按排名升序排序。
- 排除指定域名/关键词，支持手动添加后缀。

封装格式：`list`、`mrs`

## rules/

通用规则集（兼容 Surge / Mihomo），另提供部分 `.mrs` 二进制版。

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
| `rules/Lan.list` | 局域网与保留域名 |
| `rules/Lan_IP.list` / `Lan_IP.mrs` | 私有与保留 IP（不含 `198.18.0.0/15`） |
| `rules/geosite.mrs` | `geosite.list` 二进制版 |

`adblock.list` 与 `white.list` 为手工维护源，构建时自动合并/扣减，并同步生成 `adblock.yaml`。

## 使用参考

### Surge

```ini
# 非 IP 规则
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_Drop.list,REJECT-DROP,pre-matching
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_NoDrop.list,REJECT-NO-DROP
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject.list,REJECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_Rules.list,REJECT,extended-matching

# Apple
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Apple.list,Apple

# LAN & 直连
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Lan.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/direct.list,DIRECT

# IP 规则
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_IP.list,REJECT-DROP
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Lan_IP.list,DIRECT
```

### Mihomo

- 纯域名/IP 优先使用 `.mrs`：`rules/Reject.mrs`、`rules/Lan_IP.mrs`、`rules/geosite.mrs`、`CN-ip-cidr.mrs`。
- 其余规则直接使用 `rules/*.list`（`behavior: classical, format: text`）。

## 上游与协议

- [`SukkaW/Surge`](https://github.com/SukkaW/Surge)（AGPL-3.0）
- [`misakaio/chnroutes2`](https://github.com/misakaio/chnroutes2)（CC BY-SA 2.0）
- [`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip)（MIT）
- [`felixonmars/dnsmasq-china-list`](https://github.com/felixonmars/dnsmasq-china-list)（WTFPL）
