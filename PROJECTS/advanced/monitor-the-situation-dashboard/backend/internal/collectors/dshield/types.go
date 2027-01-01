/*
©AngelaMos | 2026
types.go

Types for the entries of the DShield lists

topPort and dailySummary only serve to check an entry, which is passed on as it
came. The port is a pointer, because 0 is a port too and has to be told apart
from one that is missing.

Key exports:
  RawSource - An address that scans, with the field names of the dashboard
  EnrichedSource - The same with country, classification and actor, if known

Connects to:
  client.go - checks the first entry of a list, and makes the RawSources
  collector.go - makes an EnrichedSource of each RawSource
  threat.types.ts - checks the sources in the browser
*/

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
