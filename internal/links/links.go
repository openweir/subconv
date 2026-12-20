// Package links converts share-link subscriptions, one link per line and often Base64 encoded
// as a whole, into OpenWeir mihomo proxies.
//
// The forms follow the common clients' (v2rayN's VMess JSON, Xray's VLESS and Trojan
// parameters, SIP002 Shadowsocks) and the OpenWeir panel's links (api-edge links.ts): Naive as
// naive+https and naive+quic, Mieru as mierus, Nowhere NW3 as nowhere, and Snell in the form
// Shadowrocket imports. A links subscription has proxies only; groups and rules are the
// client's.
package links

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/openweir/subconv/internal/body"
	"github.com/openweir/subconv/internal/model"
	"github.com/openweir/subconv/internal/proxy"
)

var errNoLinks = errors.New("no share links")

// Is reports text with a line that starts with a URL scheme, as share links do.
func Is(text []byte) bool {
	for line := range strings.SplitSeq(string(text), "\n") {
		if scheme(strings.TrimSpace(line)) != "" {
			return true
		}
	}
	return false
}

// scheme returns the scheme a line starts with, or "".
func scheme(line string) string {
	name, _, found := strings.Cut(line, "://")
	if !found || name == "" {
		return ""
	}
	for index, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case index > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return ""
		}
	}
	return strings.ToLower(name)
}

// Convert converts a share-link subscription, one link per line. Lines that are not links are
// skipped.
func Convert(data []byte) (*model.Result, error) {
	text := string(data)
	result := &model.Result{Format: model.FormatLinks}
	found := false
	var lines []string
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(strings.ToLower(line), "mieru://"); ok && !strings.Contains(rest, "@") {
			expanded, reason := mieruProfiles(line)
			if expanded == nil {
				found = true
				// The payload holds the credentials; name the scheme only.
				result.Warn(model.WarnUnsupportedOption, "mieru: %s", reason)
			} else if reason != "" {
				result.Warn(model.WarnIgnoredOption, "mieru: %s", reason)
			}
			lines = append(lines, expanded...)
			continue
		}
		if kind := scheme(line); kind == "mierus" || kind == "mieru" {
			expanded, reason := mieruBindings(line)
			if reason != "" {
				found = true
				result.Warn(model.WarnUnsupportedOption, "%s: %s", label(line), reason)
			}
			lines = append(lines, expanded...)
			continue
		}
		lines = append(lines, line)
	}
	for _, line := range lines {
		kind := scheme(line)
		if kind == "" {
			continue
		}
		found = true
		p, reason := parse(kind, line)
		if p == nil {
			code := model.WarnUnsupportedOption
			switch {
			case reason == "":
				code, reason = model.WarnUnsupportedProxy, "scheme "+kind
			case strings.HasPrefix(reason, "not "):
				code = model.WarnInvalidProxy // a malformed link
			}
			result.Warn(code, "%s: %s", label(line), reason)
			continue
		}
		if reason != "" {
			result.Warn(model.WarnIgnoredOption, "%s: %s", p.String("name"), reason)
		}
		result.Proxies = append(result.Proxies, p)
	}
	if !found {
		return nil, errNoLinks
	}
	return result, nil
}

// parse returns a proxy and any ignored options, or nil and the reason for rejection.
// A nil proxy with no reason means an unknown scheme.
func parse(scheme, line string) (model.Object, string) {
	switch scheme {
	case "vmess":
		return vmess(line)
	case "ss":
		return shadowsocks(line)
	case "ssr":
		return shadowsocksR(line)
	case "snell":
		return snell(line)
	}
	line, ports := portList(line)
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, "not a valid link"
	}
	port, _ := strconv.Atoi(u.Port())
	name := fragment(u)
	if name == "" {
		name = u.Hostname()
	}
	q := query(u)
	base := proxy.Base(name, u.Hostname(), port)
	var out model.Object
	reason := ""
	switch scheme {
	case "vless":
		out = proxy.Merge(base, model.New(
			"type", "vless",
			"uuid", u.User.Username(),
			"flow", q.Get("flow"),
			"udp", true,
			"encryption", proxy.VLESSEncryption(q.Get("encryption")),
		))
		out, reason = stream(out, q, "servername", "")
	case "trojan":
		out = proxy.Merge(base, model.New("type", "trojan", "password", u.User.Username(), "udp", true))
		out, reason = stream(out, q, "sni", "tls")
	case "hysteria2", "hy2":
		if u.Port() == "" {
			base.Set("port", 443)
		}
		out = proxy.Merge(base, model.New(
			"type", "hysteria2",
			"hop-interval", q.Get("hop-interval"),
			"obfs-min-packet-size", atoi(q.Get("obfs-min-packet-size")),
			"obfs-max-packet-size", atoi(q.Get("obfs-max-packet-size")),
			"password", userinfo(u),
			"up", or(q.Get("up"), mbps(q.Get("upmbps"))),
			"down", or(q.Get("down"), mbps(q.Get("downmbps"))),
			"ports", proxy.PortRanges(strings.Split(or(q.Get("mport"), ports), ",")),
			"sni", q.Get("sni"),
			"skip-cert-verify", flag(q, "insecure", "allowInsecure"),
			"alpn", list(q.Get("alpn")),
			"obfs", q.Get("obfs"),
			"obfs-password", q.Get("obfs-password"),
			"fingerprint", strings.ToLower(strings.ReplaceAll(q.Get("pinSHA256"), ":", "")),
		))
	case "hysteria":
		out = proxy.Merge(base, model.New(
			"type", "hysteria",
			"auth-str", or(q.Get("auth"), q.Get("auth_str")),
			"protocol", q.Get("protocol"),
			"up", or(q.Get("up"), mbps(q.Get("upmbps"))),
			"down", or(q.Get("down"), mbps(q.Get("downmbps"))),
			"obfs", or(q.Get("obfsParam"), q.Get("obfs")),
			"sni", q.Get("peer"),
			"skip-cert-verify", flag(q, "insecure"),
			"alpn", list(q.Get("alpn")),
			"ports", proxy.PortRanges(strings.Split(q.Get("mport"), ",")),
		))
	case "tuic":
		password, v5 := u.User.Password()
		out = proxy.Merge(base, model.New(
			"type", "tuic",
			"uuid", u.User.Username(),
			"password", password,
			"sni", q.Get("sni"),
			"alpn", list(q.Get("alpn")),
			"congestion-controller", q.Get("congestion_control"),
			"udp-relay-mode", q.Get("udp_relay_mode"),
			"skip-cert-verify", flag(q, "allow_insecure", "insecure", "allowInsecure"),
			"disable-sni", flag(q, "disable_sni"),
			"reduce-rtt", flag(q, "reduce_rtt", "zero_rtt_handshake"),
		))
		if !v5 {
			out.Rename("uuid", "token")
		}
	case "anytls":
		out = proxy.Merge(base, model.New("type", "anytls", "password", userinfo(u), "udp", true, "fingerprint", q.Get("hpkp")))
		out, reason = stream(out, q, "sni", "tls")
	case "naive+https", "naive+quic", "naive":
		// OpenWeir mihomo's native Naive; Cronet verifies the server itself.
		if u.Port() == "" {
			base.Set("port", 443)
		}
		password, _ := u.User.Password()
		out = proxy.Merge(base, model.New(
			"type", "naive",
			"username", u.User.Username(),
			"password", password,
			"sni", q.Get("sni"),
			"quic", scheme == "naive+quic",
		))
	case "socks5", "socks", "socks5h":
		user, password := credentials(u)
		out = proxy.Merge(base, model.New("type", "socks5", "username", user, "password", password, "udp", true))
	case "http", "https":
		user, password := credentials(u)
		out = proxy.Merge(base, model.New(
			"type", "http",
			"username", user,
			"password", password,
			"tls", scheme == "https",
			"sni", q.Get("sni"),
		))
	case "mierus", "mieru":
		password, _ := u.User.Password()
		ports := q.Get("port")
		out = proxy.Merge(base, model.New(
			"name", or(q.Get("profile"), name),
			"type", "mieru",
			"transport", strings.ToUpper(or(q.Get("protocol"), "TCP")),
			"username", u.User.Username(),
			"password", password,
			"multiplexing", or(q.Get("multiplexing"), "MULTIPLEXING_LOW"),
			"handshake-mode", q.Get("handshake-mode"),
			"traffic-pattern", q.Get("traffic-pattern"),
			"udp", true,
		))
		if strings.ContainsAny(ports, "-,") {
			out = proxy.Merge(out, model.New("port-range", ports))
		} else if number, err := strconv.Atoi(ports); err == nil {
			out.Set("port", number)
		}
	case "nowhere":
		for _, key := range []string{"sni", "pin"} {
			if q.Get(key) == "none" {
				q.Del(key)
			}
		}
		out = proxy.Merge(base, model.New(
			"type", "nowhere",
			"password", u.User.Username(),
			"network", or(q.Get("net"), "tcp"),
			"udp", true,
			"sni", q.Get("sni"),
			"pin", q.Get("pin"),
		))
		// Morph defaults to on, so an explicit off must be written.
		out.Set("morph", q.Get("morph") != "0")
	case "wireguard", "wg":
		out = proxy.Merge(base, model.New(
			"type", "wireguard",
			"private-key", userinfo(u),
			"public-key", or(q.Get("publickey"), q.Get("publicKey")),
			"pre-shared-key", or(q.Get("presharedkey"), q.Get("preSharedKey")),
			"dns", list(q.Get("dns")),
			"allowed-ips", list(or(q.Get("allowedips"), q.Get("allowedIPs"))),
			"persistent-keepalive", atoi(q.Get("keepalive")),
			"mtu", atoi(q.Get("mtu")),
			"udp", true,
		))
		for _, address := range list(q.Get("address")) {
			if strings.Contains(address, ":") {
				out.Set("ipv6", strings.TrimSuffix(address, "/128"))
			} else {
				out.Set("ip", strings.TrimSuffix(address, "/32"))
			}
		}
		if q.Has("reserved") {
			values := wireGuardReserved(q.Get("reserved"))
			if values == nil || len(q["reserved"]) != 1 {
				return nil, "not a valid WireGuard reserved value (want 3 bytes)"
			}
			out.Set("reserved", values)
		}
	case "ssh":
		user, password := credentials(u)
		out = proxy.Merge(base, model.New(
			"type", "ssh",
			"username", or(user, "root"),
			"password", password,
			"host-key", list(q.Get("host-key")),
			"host-key-algorithms", list(q.Get("host-key-algorithms")),
		))
	case "trojan-go":
		out = proxy.Merge(base, model.New("type", "trojan", "password", u.User.Username(), "udp", true))
		// trojan-go's own Shadowsocks layer: "ss;method;password".
		if encryption := q.Get("encryption"); encryption != "" {
			kind, rest, _ := strings.Cut(encryption, ";")
			method, password, _ := strings.Cut(rest, ";")
			if kind != "ss" {
				return nil, "trojan-go encryption " + kind
			}
			out.Set("ss-opts", model.New("enabled", true, "method", method, "password", password))
		}
		if q.Get("plugin") != "" {
			return nil, "trojan-go plugin " + q.Get("plugin")
		}
		out, reason = stream(out, q, "sni", "tls")
	case "tg":
		return nil, "a Telegram proxy, which only Telegram uses"
	default:
		return nil, ""
	}
	if out == nil {
		return nil, reason
	}
	return finish(out, q)
}

func wireGuardReserved(text string) []any {
	if strings.Contains(text, ",") {
		parts := strings.SplitN(text, ",", 4)
		if len(parts) != 3 {
			return nil
		}
		values := make([]any, 3)
		for i, part := range parts {
			n, err := strconv.ParseUint(strings.TrimSpace(part), 10, 8)
			if err != nil {
				return nil
			}
			values[i] = int(n)
		}
		return values
	}
	encoded := strings.TrimRight(text, "=")
	if len(encoded) != 4 || len(text)-len(encoded) > 2 {
		return nil
	}
	for _, encoding := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if data, err := encoding.DecodeString(encoded); err == nil && len(data) == 3 {
			return []any{int(data[0]), int(data[1]), int(data[2])}
		}
	}
	return nil
}

func naiveOptions(out *model.Object, q url.Values) []string {
	var ignored []string
	if q.Has("insecure-concurrency") {
		if n, err := strconv.Atoi(q.Get("insecure-concurrency")); err == nil {
			out.Set("insecure-concurrency", n)
		} else {
			ignored = append(ignored, "insecure-concurrency is not an integer")
		}
	}
	if q.Has("padding") {
		ignored = append(ignored, "padding is managed by the transport")
	}
	var headers model.Object
	malformed := false
	for _, block := range q["extra-headers"] {
		for line := range strings.SplitSeq(block, "\r\n") {
			if line == "" {
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				malformed = true
				continue
			}
			headers = append(headers, model.Field{Key: name, Value: strings.Trim(value, " \t")})
		}
	}
	if malformed {
		ignored = append(ignored, "extra-headers contains a line without a colon")
	}
	if len(headers) > 0 {
		out.Set("headers", headers)
	}
	return ignored
}

// stream adds Xray security and transport options. AnyTLS takes just the security options.
func stream(out model.Object, q url.Values, nameKey, fallback string) (model.Object, string) {
	if encoding := q.Get("packetEncoding"); encoding != "" && (out.String("type") == "vless" || out.String("type") == "vmess") {
		out.Set("packet-encoding", encoding)
	}
	security := or(q.Get("security"), fallback)
	switch security {
	case "none", "":
	case "tls", "xtls", "reality":
		if out.String("type") == "vless" {
			out.Set("tls", true)
		}
		out = proxy.Merge(out, model.New(
			nameKey, or(q.Get("sni"), q.Get("peer")),
			"fingerprint", q.Get("pcs"),
			"alpn", list(q.Get("alpn")),
			"skip-cert-verify", flag(q, "allowInsecure", "insecure"),
			"client-fingerprint", q.Get("fp"),
		))
		if ech := q.Get("ech"); ech != "" {
			// Xray's ECH: a Base64 config list, or a DNS server to query for it.
			config := ""
			if _, err := base64.StdEncoding.DecodeString(ech); err == nil {
				config = ech
			}
			out.Set("ech-opts", model.New("enable", true, "config", config))
		}
		if security == "reality" {
			if _, set := out.Get("client-fingerprint"); !set {
				out.Set("client-fingerprint", "chrome")
			}
			opts := model.New("public-key", q.Get("pbk"), "short-id", q.Get("sid"))
			if q.Has("support-x25519mlkem768") {
				opts.Set("support-x25519mlkem768", flag(q, "support-x25519mlkem768"))
			}
			out.Set("reality-opts", opts)
		}
	default:
		return nil, "security " + security
	}
	if out.String("type") == "anytls" {
		return out, ""
	}
	host, path := q.Get("host"), q.Get("path")
	switch kind := or(q.Get("type"), "tcp"); kind {
	case "tcp", "raw":
		if q.Get("headerType") == "http" {
			out = proxy.Merge(out, model.New("network", "http", "http-opts", model.New(
				"method", q.Get("method"),
				"path", []string{or(path, "/")},
				"headers", model.New("Host", list(host)),
			)))
		}
	case "ws", "httpupgrade":
		opts := model.New("path", path, "headers", model.New("Host", host))
		if kind == "httpupgrade" {
			opts.Set("v2ray-http-upgrade", true)
		}
		if ed := q.Get("ed"); ed != "" {
			size, err := strconv.Atoi(ed)
			if err != nil || size < 0 {
				return nil, "ed is not a valid early data size"
			}
			if kind == "httpupgrade" {
				opts.Set("v2ray-http-upgrade-fast-open", size > 0)
			} else {
				opts.Set("max-early-data", size)
				opts.Set("early-data-header-name", "Sec-WebSocket-Protocol")
			}
		}
		if header := q.Get("eh"); header != "" {
			opts.Set("early-data-header-name", header)
		}
		out = proxy.Merge(out, model.New("network", "ws", "ws-opts", opts))
	case "grpc":
		out = proxy.Merge(out, model.New("network", "grpc", "grpc-opts", model.New(
			"grpc-service-name", q.Get("serviceName"),
		)))
	case "h2", "http":
		out = proxy.Merge(out, model.New("network", "h2", "h2-opts", model.New(
			"host", list(host),
			"path", path,
		)))
	case "xhttp", "splithttp":
		if out.String("type") != "vless" {
			return nil, "XHTTP on " + out.String("type")
		}
		opts := model.New("path", path, "host", host, "mode", q.Get("mode"))
		if extra := q.Get("extra"); extra != "" {
			settings, reason := xhttpExtra(extra)
			if settings == nil {
				return nil, reason
			}
			opts = proxy.Merge(opts, settings)
		}
		out = proxy.Merge(out, model.New("network", "xhttp", "xhttp-opts", opts))
	default:
		return nil, "transport " + kind
	}
	return out, ""
}

// finish adds the options any link may carry.
func finish(out model.Object, q url.Values) (model.Object, string) {
	if udp, ok := model.Bool(q.Get("udp")); ok && q.Has("udp") {
		out.Set("udp", udp)
	}
	var ignored []string
	if out.String("type") == "naive" {
		ignored = naiveOptions(&out, q)
	}
	// Naive's Cronet opens its own connections; fast open is not its option.
	for _, key := range []string{"tfo", "fastopen"} {
		if flag(q, key) {
			if out.String("type") == "naive" {
				ignored = append(ignored, key+" is managed by Cronet")
			} else {
				out.Set("tfo", true)
			}
		}
	}
	if ech := model.AsObject(out.Value("ech-opts")); ech != nil && ech.String("config") == "" {
		ignored = append(ignored, "ech resolver cannot be selected per proxy")
	}
	if q.Get("security") == "reality" {
		for _, key := range []string{"spx", "pqv"} {
			if q.Get(key) != "" {
				ignored = append(ignored, key+" has no mihomo REALITY option")
			}
		}
	}
	if out.String("type") == "vless" && q.Get("packetEncoding") == "none" {
		out.Delete("packet-encoding")
		ignored = append(ignored, "packetEncoding none cannot disable mihomo VLESS XUDP")
	}
	if q.Get("type") == "grpc" {
		for _, key := range []string{"authority", "mode"} {
			if q.Get(key) != "" {
				ignored = append(ignored, key+" has no mihomo gRPC option")
			}
		}
	}
	if out.String("type") == "mieru" && q.Has("mtu") {
		ignored = append(ignored, "mtu has no mihomo Mieru option")
	}
	if out.String("type") == "ssr" && q.Get("group") != "" {
		ignored = append(ignored, "group is SSR subscription metadata")
	}
	return out, strings.Join(ignored, "; ")
}

// vmess reads v2rayN's Base64 JSON, and Shadowrocket's form.
func vmess(line string) (model.Object, string) {
	payload := line[len("vmess://"):]
	if end := strings.IndexAny(payload, "?#"); end >= 0 {
		payload = payload[:end] // Shadowrocket's parameters follow the Base64
	}
	data, err := body.Base64(payload)
	if err != nil {
		return nil, "not v2rayN's Base64 JSON"
	}
	var v map[string]any
	if json.Unmarshal(data, &v) != nil {
		return shadowrocketVMess(line, string(data))
	}
	text := func(key string) string {
		switch value := v[key].(type) {
		case string:
			return value
		case float64:
			return strconv.Itoa(int(value))
		case bool:
			return strconv.FormatBool(value)
		}
		return ""
	}
	out := proxy.Merge(proxy.Base(or(text("ps"), text("add")), text("add"), atoi(text("port"))), model.New(
		"type", "vmess",
		"uuid", text("id"),
		"alterId", atoi(text("aid")),
		"cipher", or(text("scy"), "auto"),
		"udp", true,
	))
	q := url.Values{}
	q.Set("type", or(text("net"), "tcp"))
	q.Set("headerType", text("type"))
	q.Set("host", text("host"))
	q.Set("path", text("path"))
	if text("net") == "ws" || text("net") == "httpupgrade" {
		if path, err := url.Parse(text("path")); err == nil {
			params := path.Query()
			if params.Has("ed") || params.Has("eh") {
				for _, key := range []string{"ed", "eh"} {
					q.Set(key, params.Get(key))
					params.Del(key)
				}
				path.RawQuery = params.Encode()
				q.Set("path", path.String())
			}
		}
	}
	q.Set("serviceName", text("path"))
	for _, key := range []string{"packetEncoding", "pcs", "method", "ech", "pbk", "sid", "support-x25519mlkem768"} {
		if text(key) != "" {
			q.Set(key, text(key))
		}
	}
	q.Set("security", text("tls"))
	q.Set("sni", text("sni"))
	q.Set("alpn", text("alpn"))
	q.Set("fp", text("fp"))
	q.Set("allowInsecure", text("allowInsecure"))
	if text("tls") != "" && text("tls") != "none" {
		out.Set("tls", true)
	}
	out, reason := stream(out, q, "servername", "")
	if out == nil {
		return nil, reason
	}
	return finish(out, q)
}

// shadowrocketVMess reads Shadowrocket's vmess://base64(cipher:uuid@host:port)?remarks=…&obfs=…
// form; decoded is the Base64 part.
func shadowrocketVMess(line, decoded string) (model.Object, string) {
	auth, address, ok := strings.Cut(decoded, "@")
	cipher, uuid, ok2 := strings.Cut(auth, ":")
	host, portText, err := net.SplitHostPort(address)
	if !ok || !ok2 || err != nil {
		return nil, "not v2rayN's Base64 JSON or Shadowrocket's form"
	}
	q := url.Values{}
	if _, rest, found := strings.Cut(line, "?"); found {
		rest, _, _ = strings.Cut(rest, "#")
		q, _ = url.ParseQuery(rest)
	}
	out := proxy.Merge(proxy.Base(or(q.Get("remarks"), host), host, atoi(portText)), model.New(
		"type", "vmess",
		"uuid", uuid,
		"alterId", atoi(q.Get("alterId")),
		"cipher", or(cipher, "auto"),
		"udp", true,
	))
	stream := url.Values{}
	switch q.Get("obfs") {
	case "websocket", "ws":
		stream.Set("type", "ws")
	case "h2", "http":
		stream.Set("type", "h2")
	case "grpc":
		stream.Set("type", "grpc")
	}
	stream.Set("host", q.Get("obfsParam"))
	stream.Set("path", q.Get("path"))
	stream.Set("serviceName", q.Get("path"))
	if q.Get("tls") == "1" {
		stream.Set("security", "tls")
	}
	stream.Set("sni", q.Get("peer"))
	for _, key := range []string{"alpn", "fp", "ed", "eh", "pcs"} {
		stream.Set(key, q.Get(key))
	}
	stream.Set("allowInsecure", q.Get("allowInsecure"))
	out, reason := withStream(out, stream)
	if out == nil {
		return nil, reason
	}
	return finish(out, q)
}

func withStream(out model.Object, q url.Values) (model.Object, string) {
	if q.Get("security") == "tls" {
		out.Set("tls", true)
	}
	return stream(out, q, "servername", "")
}

// xhttpExtra maps Xray's XHTTP extra JSON onto mihomo's xhttp-opts; settings mihomo lacks refuse
// the proxy rather than change how it talks to the server.
func xhttpExtra(text string) (model.Object, string) {
	value, err := model.Decode([]byte(text))
	extra := model.AsObject(value)
	if err != nil || extra == nil {
		return nil, "XHTTP extra settings that are not JSON"
	}
	keys := map[string]string{
		"headers": "headers", "xPaddingBytes": "x-padding-bytes", "noGRPCHeader": "no-grpc-header",
		"xPaddingObfsMode": "x-padding-obfs-mode", "xPaddingKey": "x-padding-key", "xPaddingHeader": "x-padding-header",
		"xPaddingPlacement": "x-padding-placement", "xPaddingMethod": "x-padding-method", "uplinkHTTPMethod": "uplink-http-method",
		"sessionIDPlacement": "session-placement", "sessionIDKey": "session-key", "sessionIDTable": "session-table",
		"sessionPlacement": "session-placement", "sessionKey": "session-key", "sessionIDLength": "session-length",
		"seqPlacement": "seq-placement", "seqKey": "seq-key", "uplinkDataPlacement": "uplink-data-placement",
		"uplinkDataKey": "uplink-data-key", "uplinkChunkSize": "uplink-chunk-size", "maxReceiveBufferPerStream": "max-receive-buffer-per-stream",
		"scMaxEachPostBytes": "sc-max-each-post-bytes", "scMinPostsIntervalMs": "sc-min-posts-interval-ms",
		"xmux": "reuse-settings", "mode": "mode", "host": "host", "path": "path",
	}
	xmux := map[string]string{
		"maxConcurrency": "max-concurrency", "maxConnections": "max-connections", "cMaxReuseTimes": "c-max-reuse-times",
		"hMaxRequestTimes": "h-max-request-times", "hMaxReusableSecs": "h-max-reusable-secs", "hKeepAlivePeriod": "h-keep-alive-period",
	}
	var out model.Object
	for _, field := range extra {
		key, ok := keys[field.Key]
		if !ok {
			return nil, "XHTTP extra setting " + field.Key
		}
		value := field.Value
		if key == "reuse-settings" {
			var reuse model.Object
			for _, setting := range model.AsObject(value) {
				name, ok := xmux[setting.Key]
				if !ok {
					return nil, "XHTTP xmux setting " + setting.Key
				}
				text, _ := model.Text(setting.Value)
				if name == "h-keep-alive-period" {
					reuse = append(reuse, model.Field{Key: name, Value: setting.Value})
				} else {
					reuse = append(reuse, model.Field{Key: name, Value: text})
				}
			}
			value = reuse
		} else if text, ok := value.(int); ok && key != "no-grpc-header" && key != "max-receive-buffer-per-stream" {
			value = strconv.Itoa(text)
		}
		out.Set(key, value)
	}
	return out, ""
}

// portList takes a port list out of a link's authority, as Hysteria 2 links write port hopping
// ("host:443,20000-30000"), and returns the link with the first port.
func portList(line string) (string, string) {
	rest, ok := strings.CutPrefix(line, line[:strings.Index(line, "://")+3])
	if !ok {
		return line, ""
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	colon := strings.LastIndex(authority, ":")
	if colon <= at || !strings.ContainsAny(authority[colon:], ",-") {
		return line, ""
	}
	ports := authority[colon+1:]
	first := strings.FieldsFunc(ports, func(r rune) bool { return r == ',' || r == '-' })
	if len(first) == 0 {
		return line, ""
	}
	prefix := line[:len(line)-len(rest)]
	return prefix + authority[:colon+1] + first[0] + rest[end:], ports
}

// shadowsocks reads SIP002, with Base64 or percent-encoded userinfo, and the legacy form that
// encodes the whole "method:password@host:port".
func shadowsocks(line string) (model.Object, string) {
	rest := line[len("ss://"):]
	name := ""
	if index := strings.Index(rest, "#"); index >= 0 {
		name, _ = url.PathUnescape(rest[index+1:])
		rest = rest[:index]
	}
	if !strings.Contains(rest, "@") {
		decoded, err := body.Base64(strings.SplitN(rest, "?", 2)[0])
		if err != nil {
			return nil, "not a SIP002 link"
		}
		_, params, found := strings.Cut(rest, "?")
		rest = string(decoded)
		if found {
			rest += "?" + params
		}
	}
	u, err := url.Parse("ss://" + rest)
	if err != nil || u.Hostname() == "" {
		return nil, "not a SIP002 link"
	}
	method, password := u.User.Username(), ""
	if pass, set := u.User.Password(); set {
		password = pass
	} else if decoded, err := body.Base64(method); err == nil {
		method, password, _ = strings.Cut(string(decoded), ":")
	}
	port, _ := strconv.Atoi(u.Port())
	out := proxy.Merge(proxy.Base(or(name, u.Hostname()), u.Hostname(), port), model.New(
		"type", "ss",
		"cipher", method,
		"password", password,
		"udp", true,
	))
	q := query(u)
	if flag(q, "udp-over-tcp", "uot") {
		out.Set("udp-over-tcp", true)
	}
	if plugin := q.Get("plugin"); plugin != "" {
		kind, options, _ := strings.Cut(plugin, ";")
		fields, reason := proxy.ShadowsocksPlugin(kind, proxy.PluginOptions(options))
		if reason != "" {
			return nil, reason
		}
		out = proxy.Merge(out, fields)
	}
	return finish(out, q)
}

// shadowsocksR reads ssr://base64url(host:port:protocol:method:obfs:base64(password)/?params).
func shadowsocksR(line string) (model.Object, string) {
	decoded, err := body.Base64(line[len("ssr://"):])
	if err != nil {
		return nil, "not an SSR link"
	}
	main, params, _ := strings.Cut(string(decoded), "/?")
	parts := strings.Split(main, ":")
	if len(parts) < 6 {
		return nil, "not an SSR link"
	}
	// The host may be IPv6 and contain colons: the last five fields are fixed.
	n := len(parts)
	host := strings.Join(parts[:n-5], ":")
	password, _ := body.Base64(parts[n-1])
	q, _ := url.ParseQuery(params)
	text := func(key string) string {
		value, _ := body.Base64(q.Get(key))
		return string(value)
	}
	out := proxy.Merge(proxy.Base(or(text("remarks"), host), host, atoi(parts[n-5])), model.New(
		"type", "ssr",
		"cipher", parts[n-3],
		"password", string(password),
		"protocol", parts[n-4],
		"protocol-param", text("protoparam"),
		"obfs", parts[n-2],
		"obfs-param", text("obfsparam"),
		"udp", true,
	))
	return finish(out, q)
}

// snell reads the form Shadowrocket imports, which the OpenWeir panel writes:
// snell://base64(method:psk)@host:port?[plugin=obfs-local;obfs=…&]version=…[&mode=…].
func snell(line string) (model.Object, string) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, "not a Snell link"
	}
	psk := u.User.Username()
	if decoded, err := body.Base64(psk); err == nil {
		_, key, found := strings.Cut(string(decoded), ":")
		if found {
			psk = key
		}
	}
	q := query(u)
	port, _ := strconv.Atoi(u.Port())
	version := atoi(or(q.Get("version"), "4"))
	out := proxy.Merge(proxy.Base(or(fragment(u), u.Hostname()), u.Hostname(), port), model.New(
		"type", "snell",
		"psk", psk,
		"userkey", q.Get("userkey"),
		"version", version,
		"udp", version >= 3,
	))
	if mode := q.Get("mode"); version == 6 && mode != "" && mode != "default" {
		out.Set("mode", mode)
	}
	obfs, host := q.Get("obfs"), q.Get("obfs-host")
	if plugin := q.Get("plugin"); plugin != "" {
		_, options, _ := strings.Cut(plugin, ";")
		opts := proxy.PluginOptions(options)
		obfs = or(opts["obfs"], obfs)
		host = or(opts["obfs-host"], host)
	}
	if obfs != "" {
		if version >= 6 {
			return nil, "Snell v6 has no obfs"
		}
		out = proxy.Merge(out, model.New("obfs-opts", model.New("mode", obfs, "host", host)))
	}
	return finish(out, q)
}

// query parses a link's query on "&" alone. url.Query drops pairs with a ";", which SIP003
// plugin options ("plugin=obfs-local;obfs=http") are full of.
func query(u *url.URL) url.Values {
	values := url.Values{}
	for pair := range strings.SplitSeq(u.RawQuery, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		key, errKey := url.QueryUnescape(key)
		if key == "reserved" && (u.Scheme == "wg" || u.Scheme == "wireguard") {
			// A literal '+' is Base64 data, but a space in a comma-separated list.
			decoded, err := url.PathUnescape(value)
			if err != nil || !strings.Contains(decoded, ",") {
				values.Add(key, decoded)
				continue
			}
		}
		value, errValue := url.QueryUnescape(value)
		if errKey == nil && errValue == nil {
			values.Add(key, value)
		}
	}
	return values
}

func fragment(u *url.URL) string {
	if u.Fragment != "" {
		return u.Fragment
	}
	name, _ := url.PathUnescape(u.RawFragment)
	return name
}

// userinfo returns a link's whole userinfo, which some schemes use as one secret.
func userinfo(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	if password, set := u.User.Password(); set {
		return u.User.Username() + ":" + password
	}
	return u.User.Username()
}

// credentials reads user:password, or Base64 of it as some SOCKS links write.
func credentials(u *url.URL) (string, string) {
	if u.User == nil {
		return "", ""
	}
	if password, set := u.User.Password(); set {
		return u.User.Username(), password
	}
	if decoded, err := body.Base64(u.User.Username()); err == nil && bytes.Contains(decoded, []byte(":")) {
		user, password, _ := strings.Cut(string(decoded), ":")
		return user, password
	}
	return u.User.Username(), ""
}

func label(line string) string {
	if index := strings.LastIndex(line, "#"); index >= 0 {
		if name, err := url.PathUnescape(line[index+1:]); err == nil && name != "" {
			return name
		}
	}
	kind := scheme(line)
	// Only a host name or address: a Base64 payload where the host goes holds credentials.
	if u, err := url.Parse(line); err == nil && strings.ContainsAny(u.Hostname(), ".:") && len(u.Host) <= 64 {
		if u.Port() == "" {
			return kind + " " + u.Hostname()
		}
		return kind + " " + net.JoinHostPort(u.Hostname(), u.Port())
	}
	return kind + " link"
}

func flag(q url.Values, keys ...string) bool {
	for _, key := range keys {
		if value := q.Get(key); value == "1" || value == "true" {
			return true
		}
	}
	return false
}

func list(text string) []string {
	var out []string
	for part := range strings.SplitSeq(text, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func mbps(value string) string {
	if speed := atoi(value); speed > 0 {
		return fmt.Sprintf("%d Mbps", speed)
	}
	return ""
}

func atoi(text string) int {
	value, _ := strconv.Atoi(strings.TrimSpace(text))
	return value
}

func or(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
