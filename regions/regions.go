// Package regions is the table of countries and regions a proxy node can be in, shared by OpenWeir's
// clients: each region's code (ISO 3166-1 alpha-2), where it is on a map, its name in the clients'
// languages, and how a node's name says it. Its data is [JSON], which clients in other languages read
// as it is, so that every client places a node the same way.
//
// The table holds every region of ISO 3166-1 but the U.S. Outlying Islands, whose code and flag
// stand for the United States, as providers use them. Names come from CLDR, short form, with the
// regions proxies usually sit in named as clients have always shown them; places sit at a usual
// exit city, or else at zone.tab's first zone, or else on the island (Bouvet, Heard & McDonald).
// A region's place names are its names in every language and its main cities, but those another
// place or a common word also says.
//
// [Of] reads a name in five passes, so that a more specific mention wins: a flag emoji of any
// region but the last ones, a flag being the region with its code, else the first region whose
// codes hold it; then the longest place name of those regions ("印度尼西亚" over "印度", "Papua New
// Guinea" over "Guinea"), never read across the name's spaces ("上海 地区" does not say 海地), and a
// Latin one standing as a word ("Oman" is not in "Romania"), with or without its own spaces
// ("HongKong"); then a code such as HK or USA standing as a word, which only the regions proxies
// usually sit in have, since codes like AI or TV are common words in node names; then the place
// names of the last regions, and last their flags. The last regions are the mainland, which
// "中国香港" or "China Telecom" also mention and whose flag some providers put on Taiwan's nodes,
// and Jersey and Georgia, also places in the United States.
package regions

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

//go:embed regions.json
var data []byte

// A Region is one place in the table.
type Region struct {
	// Code is the ISO 3166-1 alpha-2 code.
	Code string `json:"code"`
	// Lon and Lat place the region's usual exit city on a map.
	Lon float64 `json:"lon"`
	Lat float64 `json:"lat"`
	// Names are the region's names by language: en, zh-CN, zh-TW, ja, ko, de, fr, es, it and pt.
	Names map[string]string `json:"names"`
	// Words are the place names that put a node here, in lowercase.
	Words []string `json:"words"`
	// Codes are the codes that put a node here when they stand as a word, matched as written, or
	// as a flag that no region's code is.
	Codes []string `json:"codes"`
	// Last regions are named last: their place names and flags count only after every other pass.
	Last bool `json:"last,omitempty"`
}

// A Table is a version of the region table: the one built in ([Default]) or a newer one a client
// downloaded ([Parse]).
type Table struct {
	regions []Region
	raw     []byte
}

var defaultTable = func() *Table {
	t, err := Parse(data)
	if err != nil {
		panic("regions: " + err.Error())
	}
	return t
}()

// Default returns the table built into this package.
func Default() *Table { return defaultTable }

// Parse reads a table as [Table.JSON] writes it. It refuses one that repeats a code, misses a
// name in English or a place name, or puts a region off the map.
func Parse(data []byte) (*Table, error) {
	var regions []Region
	if err := json.Unmarshal(data, &regions); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, region := range regions {
		code := region.Code
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' || code == "ZZ" || seen[code] {
			return nil, fmt.Errorf("region code %q", code)
		}
		seen[code] = true
		if region.Names["en"] == "" || len(region.Words) == 0 || region.Lon < -180 || region.Lon > 180 || region.Lat < -90 || region.Lat > 90 {
			return nil, fmt.Errorf("region %s is incomplete", code)
		}
		for _, word := range region.Words {
			if word == "" || word != strings.ToLower(word) {
				return nil, fmt.Errorf("region %s: place name %q", code, word)
			}
		}
	}
	if len(regions) == 0 {
		return nil, errors.New("no regions")
	}
	return &Table{regions: regions, raw: append([]byte(nil), data...)}, nil
}

// JSON returns the table as clients in other languages read it.
func (t *Table) JSON() []byte { return append([]byte(nil), t.raw...) }

// All returns the regions in table order.
func (t *Table) All() []Region { return slices.Clone(t.regions) }

// Get returns the region with the code.
func (t *Table) Get(code string) (Region, bool) {
	for _, region := range t.regions {
		if region.Code == code {
			return region, true
		}
	}
	return Region{}, false
}

// JSON returns the built-in table as clients in other languages read it.
func JSON() []byte { return defaultTable.JSON() }

// All returns the regions of the built-in table in its order.
func All() []Region { return defaultTable.All() }

// Get returns the region of the built-in table with the code.
func Get(code string) (Region, bool) { return defaultTable.Get(code) }

// Of returns the code of the region the built-in table places a node's name in, or "".
func Of(name string) string { return defaultTable.Of(name) }

// Name returns the region's name in the language of a BCP 47 tag, in English when the table has
// none in it. Chinese is in the tag's script, else traditional for a place that writes it, else
// simplified.
func (r Region) Name(tag string) string {
	tag = strings.ToLower(strings.ReplaceAll(tag, "_", "-"))
	language, rest, _ := strings.Cut(tag, "-")
	key := language
	if language == "zh" {
		key = "zh-CN"
		parts := strings.Split(rest, "-")
		if !slices.Contains(parts, "hans") && slices.ContainsFunc(parts, func(part string) bool {
			return part == "hant" || part == "tw" || part == "hk" || part == "mo"
		}) {
			key = "zh-TW"
		}
	}
	if name, ok := r.Names[key]; ok {
		return name
	}
	return r.Names["en"]
}

// Flag returns the region's flag emoji.
func (r Region) Flag() string {
	return string([]rune{rune(r.Code[0]) - 'A' + 0x1F1E6, rune(r.Code[1]) - 'A' + 0x1F1E6})
}

// Of returns the code of the region a node's name says it is in, or "" when it names none.
func (t *Table) Of(name string) string {
	text := strings.Join(strings.Fields(strings.ToLower(name)), " ")
	if code := t.flag(name, false); code != "" {
		return code
	}
	if code := t.longest(text, false); code != "" {
		return code
	}
	for _, region := range t.regions {
		for _, code := range region.Codes {
			if standsAlone(name, code, region.Last) {
				return region.Code
			}
		}
	}
	if code := t.longest(text, true); code != "" {
		return code
	}
	return t.flag(name, true)
}

func (t *Table) longest(text string, last bool) string {
	best, size := "", 0
	for _, region := range t.regions {
		if region.Last != last {
			continue
		}
		for _, word := range region.Words {
			if n := utf8.RuneCountInString(word); n > size && says(text, word) {
				best, size = region.Code, n
			}
		}
	}
	return best
}

func says(text, word string) bool {
	joined := strings.Join(strings.Fields(word), "")
	if !latin(word) {
		return strings.Contains(text, word) || strings.Contains(text, joined)
	}
	return standsAlone(text, word, false) || standsAlone(text, joined, false)
}

func latin(word string) bool {
	for i := 0; i < len(word); i++ {
		if !letter(word[i], false) && word[i] != ' ' {
			return false
		}
	}
	return true
}

func (t *Table) flag(name string, last bool) string {
	runes := []rune(name)
	for i := 0; i+1 < len(runes); i++ {
		if indicator(runes[i]) && indicator(runes[i+1]) {
			code := string([]rune{runes[i] - 0x1F1E6 + 'A', runes[i+1] - 0x1F1E6 + 'A'})
			if region, ok := t.flagged(code); ok && region.Last == last {
				return region.Code
			}
			i++
		}
	}
	return ""
}

func (t *Table) flagged(code string) (Region, bool) {
	if region, ok := t.Get(code); ok {
		return region, true
	}
	for _, region := range t.regions {
		if slices.Contains(region.Codes, code) {
			return region, true
		}
	}
	return Region{}, false
}

func indicator(char rune) bool { return char >= 0x1F1E6 && char <= 0x1F1FF }

// standsAlone reports whether code is in name with no ASCII letter on either side; a strict code
// (the mainland's CN) must not run into a digit either, as in the line name CN2.
func standsAlone(name, code string, strict bool) bool {
	if code == "" {
		return false
	}
	for from := 0; ; {
		at := strings.Index(name[from:], code)
		if at < 0 {
			return false
		}
		start, end := from+at, from+at+len(code)
		if (start == 0 || !letter(name[start-1], false)) && (end == len(name) || !letter(name[end], strict)) {
			return true
		}
		from = start + 1
	}
}

func letter(char byte, digits bool) bool {
	return 'A' <= char && char <= 'Z' || 'a' <= char && char <= 'z' || digits && '0' <= char && char <= '9'
}
