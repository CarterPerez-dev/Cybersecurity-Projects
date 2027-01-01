// ©AngelaMos | 2026
// subject.go

package alerts

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	fieldSeparator = " | "
	pathSeparator  = "."
)

// A topic that reports one level that keeps changing, such as space weather,
// has no entry. All of its events are about the same thing, so they have to
// share a cooldown.
var subjects = map[events.Topic]struct{ key, line []string }{
	events.TopicBGPHijack: {
		key: []string{"id"},
		line: []string{
			"hijackerAsn", "hijackerCountry", "prefixes", "confidenceScore",
		},
	},
	events.TopicCoinbasePrice: {
		key:  []string{"symbol"},
		line: []string{"symbol", "price", "change_pct_1h"},
	},
	events.TopicCVENew: {
		key:  []string{"CveID"},
		line: []string{"CveID", "Severity", "CVSS"},
	},
	events.TopicEarthquake: {
		key:  []string{"id"},
		line: []string{"properties.mag", "properties.place"},
	},
	events.TopicGDELTSpike: {
		key:  []string{"theme", "time"},
		line: []string{"theme", "time", "count"},
	},
	events.TopicInternetOutage: {
		key: []string{"id", "endDate"},
		line: []string{
			"locations", "networksDownPct", "reason", "startDate", "endDate",
		},
	},
	events.TopicKEVAdded: {
		key:  []string{"cveID"},
		line: []string{"cveID", "vendorProject", "product"},
	},
	events.TopicRansomwareVictim: {
		key:  []string{"post_title", "group_name", "discovered"},
		line: []string{"post_title", "group_name", "country"},
	},
	events.TopicWikipediaITN: {
		key:  []string{"id"},
		line: []string{"text"},
	},
}

func joinFields(payload map[string]any, paths []string) string {
	values := make([]string, 0, len(paths))
	for _, path := range paths {
		if v := fieldText(lookup(payload, path)); v != "" {
			values = append(values, v)
		}
	}
	return strings.Join(values, fieldSeparator)
}

func lookup(payload map[string]any, path string) any {
	name, rest, nested := strings.Cut(path, pathSeparator)
	if !nested {
		return payload[name]
	}
	inner, _ := payload[name].(map[string]any)
	return lookup(inner, rest)
}

func fieldText(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case []any:
		items := make([]string, len(v))
		for i := range v {
			items[i] = fieldText(v[i])
		}
		return strings.Join(items, ", ")
	default:
		return strings.Join(strings.Fields(fmt.Sprint(v)), " ")
	}
}
