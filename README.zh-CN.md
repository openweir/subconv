# subconv

[English](README.md)

把各种常见格式的代理订阅转换成 OpenWeir 订阅格式，也就是
[OpenWeir mihomo](https://github.com/openweir/mihomo) 能直接加载的 `proxies`、`proxy-providers`、
`proxy-groups`、`rule-providers` 和 `rules`。纯 Go 实现，转换本身不做任何网络或文件 I/O。

## 支持的输入

| 输入 | 转换内容 |
| --- | --- |
| Clash / mihomo / Stash YAML | 全部五个部分，逐项修复，修不好的单独剔除 |
| sing-box JSON（1.11–1.13） | 出站、端点、策略组、规则集、规则 |
| Xray / V2Ray JSON | 出站及传输设置、负载均衡器、路由规则 |
| 分享链接（明文或 Base64） | vless、vmess、trojan、ss、ssr、hysteria2、hysteria、tuic、anytls、naive、socks、http、ssh、wireguard、snell、mieru、nowhere |
| Surge、Surfboard、Loon、Shadowrocket | 节点、策略组、规则、规则列表 |
| Quantumult X | 节点、策略、分流 |
| SIP008、`ssd://` | Shadowsocks 节点 |
| 规则集内容 | Clash YAML 与文本、MRS、Surge / Loon / Quantumult X 列表、sing-box 源格式 JSON |

各格式的转换细节、哪些内容会被剔除及原因、警告代码一览见
[docs/conversion.md](docs/conversion.md)；代码结构与测试见 [docs/architecture.md](docs/architecture.md)。

## 用法

```go
result, err := subconv.Convert(body) // 自动识别格式；可用 errors.Is 判断 subconv.ErrWebPage、ErrMessage、ErrEmpty
fragment, err := result.YAML()       // 五个部分的 YAML
for _, w := range result.Warnings {  // 被剔除或改动的内容：稳定的代码加上具体条目
	log.Printf("%s: %s", w.Code, w.Detail)
}
stats := result.RuleStats            // Total、Dropped、Match：规则转换得是否完整

// 可直接运行的完整配置。Rules：""（自动）| "template" | "subscription"；
// Client：*rules.Client；Head：加上 OpenWeir 默认头部
config, err := subconv.Build(ctx, body, subconv.Options{Client: client, Head: true})

// 客户端自行下载的 provider
set, err := subconv.ConvertRuleSet(body, "domain", "text") // set.Behavior、set.Format、set.Body
proxies, err := subconv.ConvertProxies(body)
```

`Build` 遇到没有规则（或规则转换损失较大）的订阅时，改用本仓库 `rules` 分支上的模板分流。该分支每天从
dler-io/Rules 重新生成，经兼容 jsDelivr 的 CDN 和 GitHub 分发；`rules` 包负责获取模板、按 manifest
校验并缓存，详见 [docs/rules.md](docs/rules.md)。

另有两张 OpenWeir 各客户端共用的表，其他语言的客户端可以直接读它们的 JSON：

- `regions`：节点可能所在的所有国家和地区，含地图位置、客户端十种语言的名称，以及用来识别它的地名和代码；
  `regions.Of(name)` 按节点名判断地区。
- `mirrors`：GitHub 仓库文件和 Release 文件的镜像主机，按尝试顺序排列；`mirrors.Fastest` 先测一次速度。

## 命令行

```bash
go run ./cmd/subconv subscription.txt         # 输出 YAML，警告打印到 stderr
go run ./cmd/subconv -json subscription.txt   # 以 JSON 输出完整结果
```

## 使用者

OpenWeir 的桌面客户端、Android 客户端、iOS 客户端和 OpenWrt 插件都直接引用本库。

## 许可证

GPL-3.0，见 [LICENSE](LICENSE)。
