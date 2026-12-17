package regions

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestOf(t *testing.T) {
	for name, want := range map[string]string{
		"香港 01": "HK", "🇭🇰 HK-02 IPLC": "HK", "HKG01": "HK", "HK01": "HK", "Hong Kong 03": "HK", "HongKong": "HK",
		"深港专线 02": "HK", "中国香港 IPLC": "HK", "CN2 GIA 香港": "HK",
		"🇨🇳 台湾 01": "TW", "🇯🇵 东京 02": "JP", "🇯🇵 Tokyo": "JP", "JP01": "JP",
		"US-LA 0.1x": "US", "USA 01": "US", "美国 洛杉矶 CN2 GIA": "US", "Los Angeles 01": "US",
		"RUSSIA 1": "RU", "🇷🇺 Moscow": "RU", "🇩🇪 Node": "DE", "UK-03": "GB", "UK 01": "GB",
		"印度尼西亚 01": "ID", "印度 孟买": "IN", "澳门 01": "MO", "澳洲 悉尼": "AU", "Singapore Premium": "SG",
		"回国 上海": "CN", "回国专线": "CN", "Kuala Lumpur": "MY", "São Paulo": "BR",
		"plus 1": "", "Mars 1": "", "Node 7": "", "HKT 01": "", "CN2 GIA": "", "剩余流量 12 GB": "",
		"Premium 100GB": "", "🇰🇪 Nairobi": "KE", "肯尼亚 01": "KE", "Romania 01": "RO", "Somalia": "SO",
		"Papua New Guinea": "PG", "巴布亚新几内亚": "PG", "索马里": "SO", "New Jersey 01": "US", "AI 专线": "",
		"Netflix NF": "", "内蒙古": "", "南韓 01": "KR", "North Korea": "KP",
		"🇺🇲 US 01": "US", "🇺🇲 USA-LA": "US", "🇺🇲 美西 02": "US", "🇨🇳 TW 01": "TW", "🇨🇳 Node": "CN",
		"🇺🇸 US Atlanta Georgia": "US", "US Atlanta Georgia": "US", "Jersey City US": "US", "Georgia 01": "GE", "Jersey": "JE",
		"上海 地区": "", "🇭🇰 HK | To Go": "HK", "HK | To Go": "HK", "Togo 01": "TG", "İstanbul": "TR",
		"Bouvet Island": "BV", "布韦岛": "BV", "🇧🇻 Node": "BV", "赫德岛和麦克唐纳群岛 01": "HM", "🇭🇲 01": "HM",
		"U.S. Outlying Islands": "UM", "美国本土外小岛屿": "UM", "🇺🇲 Node 3": "US", "🇺🇲": "US", "UM 01": "US",
		"シンガポール 01": "SG", "ドイツ 02": "DE", "アルゼンチン": "AR", "독일 03": "DE", "대한민국 01": "KR", "미국 서부": "US",
		"Deutschland 04": "DE", "Vereinigte Staaten": "US", "Südkorea": "KR", "Österreich 01": "AT", "Estados Unidos 05": "US",
		"Japón 01": "JP", "Royaume-Uni": "GB", "Reino Unido 02": "GB", "Paesi Bassi": "NL", "Brasil 01": "BR",
		"Buenos Aires 01": "AR", "布宜诺斯艾利斯": "AR", "Tel Aviv": "IL", "特拉维夫 02": "IL", "Karachi": "PK",
		"乌兰巴托": "MN", "Ulaanbaatar": "MN", "蒙古國 01": "MN", "内蒙古 呼和浩特": "", "내몽골": "", "Querétaro": "MX",
		"Mexico City 01": "MX", "新德里": "IN", "Bangalore": "IN", "Chennai 02": "IN", "Hyderabad": "IN",
		"St Petersburg": "RU", "St. Petersburg": "RU", "海参崴 01": "RU", "Novosibirsk": "RU", "安卡拉": "TR",
		"Cape Town": "ZA", "Lagos 01": "NG", "利雅得": "SA", "Bogotá": "CO", "Bogota 01": "CO", "Lima": "PE", "Almaty": "KZ",
		"Kyiv 01": "UA", "Kraków": "PL", "Milano": "IT", "巴塞罗那": "ES", "Hamina": "FI", "美西 01": "US", "美东 02": "US",
		"Granada": "", "Santiago": "", "Congo": "", "Salvador 01": "", "Long Island": "", "HK-USA 01": "HK", "香港 USA": "HK",
	} {
		if got := Of(name); got != want {
			t.Errorf("Of(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestTable(t *testing.T) {
	seen := map[string]string{}
	for _, region := range All() {
		for _, language := range []string{"en", "zh-CN", "zh-TW", "ja", "ko", "de", "fr", "es", "it", "pt"} {
			if region.Names[language] == "" {
				t.Errorf("%s has no %s name", region.Code, language)
			}
		}
		if len(region.Code) != 2 || len(region.Words) == 0 {
			t.Errorf("incomplete region %+v", region)
		}
		if region.Lon < -180 || region.Lon > 180 || region.Lat < -90 || region.Lat > 90 {
			t.Errorf("%s is off the map", region.Code)
		}
		for _, code := range append([]string{"code:" + region.Code}, region.Codes...) {
			if other, ok := seen[code]; ok {
				t.Errorf("%s is both %s and %s", code, other, region.Code)
			}
			seen[code] = region.Code
		}
	}
	var raw []map[string]any
	if err := json.Unmarshal(JSON(), &raw); err != nil || len(raw) != len(All()) {
		t.Fatalf("JSON() does not hold the table: %v", err)
	}
}

func TestNameAndFlag(t *testing.T) {
	jp, _ := Get("JP")
	for tag, want := range map[string]string{"zh": "日本", "zh-CN": "日本", "zh_TW": "日本", "en": "Japan", "fr": "Japon", "ko-KR": "일본", "nl": "Japan"} {
		if got := jp.Name(tag); got != want {
			t.Errorf("Name(%q) = %q, want %q", tag, got, want)
		}
	}
	tw, _ := Get("TW")
	for tag, want := range map[string]string{
		"zh-Hant-HK": "台灣", "zh-Hans": "台湾", "zh-Hans-TW": "台湾", "zh_Hans_HK": "台湾", "zh-Hant-CN": "台灣",
		"zh-TW": "台灣", "zh-MO": "台灣", "zh-SG": "台湾",
	} {
		if got := tw.Name(tag); got != want {
			t.Errorf("TW Name(%q) = %q, want %q", tag, got, want)
		}
	}
	if len(All()) < 240 {
		t.Errorf("the table has %d regions", len(All()))
	}
	if jp.Flag() != "🇯🇵" {
		t.Errorf("Flag() = %q", jp.Flag())
	}
	if _, ok := Get("ZZ"); ok {
		t.Error("ZZ is not a region")
	}
}

func TestParse(t *testing.T) {
	table, err := Parse([]byte(`[{"code":"KE","lon":36.8,"lat":-1.3,"names":{"en":"Kenya"},"words":["kenya","内罗毕"],"codes":["KE"]}]`))
	if err != nil {
		t.Fatal(err)
	}
	if table.Of("内罗毕 01") != "KE" || table.Of("KE-02") != "KE" || table.Of("Tokyo") != "" {
		t.Error("a parsed table places names by its own regions")
	}
	if blank, err := Parse([]byte(`[{"code":"KE","names":{"en":"Kenya"},"words":["kenya"," "],"codes":[""]}]`)); err != nil || blank.Of("Nairobi") != "" {
		t.Error("an empty code or place name says nothing")
	}
	if !bytes.Equal(Default().JSON(), JSON()) || len(Default().All()) != len(All()) {
		t.Error("the default table is the built-in one")
	}
	for _, bad := range []string{
		`[]`, `{}`,
		`[{"code":"ke","names":{"en":"Kenya"},"words":["kenya"]}]`,
		`[{"code":"ZZ","names":{"en":"Other"},"words":["other"]}]`,
		`[{"code":"KE","names":{"en":"Kenya"},"words":["Kenya"]}]`,
		`[{"code":"KE","names":{"zh-CN":"肯尼亚"},"words":["kenya"]}]`,
		`[{"code":"KE","lat":91,"names":{"en":"Kenya"},"words":["kenya"]}]`,
		`[{"code":"KE","names":{"en":"Kenya"},"words":["kenya"]},{"code":"KE","names":{"en":"Kenya"},"words":["kenya"]}]`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("Parse(%s) passed", bad)
		}
	}
}
