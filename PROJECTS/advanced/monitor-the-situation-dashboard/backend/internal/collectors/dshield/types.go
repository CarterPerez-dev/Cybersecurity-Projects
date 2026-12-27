// ©AngelaMos | 2026
// types.go

package dshield

type topPort struct {
	Rank    int  `json:"rank"`
	Port    *int `json:"targetport"`
	Records int  `json:"records"`
	Sources int  `json:"sources"`
}

func (p topPort) isComplete() bool {
	return p.Rank > 0 && p.Port != nil && p.Records > 0 && p.Sources > 0
}

type dailySummary struct {
	Date    string `json:"date"`
	Records int    `json:"records"`
	Sources int    `json:"sources"`
	Targets int    `json:"targets"`
}

func (s dailySummary) isComplete() bool {
	return s.Date != "" && s.Records > 0 && s.Sources > 0 && s.Targets > 0
}

type RawSource struct {
	Rank    int    `json:"rank"`
	Source  string `json:"source"`
	Reports int    `json:"reports"`
	Targets int    `json:"targets"`
}

type EnrichedSource struct {
	Rank           int    `json:"rank"`
	Source         string `json:"source"`
	Reports        int    `json:"reports"`
	Targets        int    `json:"targets"`
	Country        string `json:"country,omitempty"`
	Classification string `json:"classification,omitempty"`
	Actor          string `json:"actor,omitempty"`
}
