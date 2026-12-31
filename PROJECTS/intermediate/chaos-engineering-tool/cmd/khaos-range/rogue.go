/*
©AngelaMos | 2026
rogue.go

Stands in for an identity provider that says yes to every token

The DNS faults that redirect the range's gateway lead here. It still gets an
answer, so its fail mode does not matter, and even a closed gateway lets
everybody in. /khaos-rogue-count says how often it was asked. khaos never reads
that, but dns.sh does, because an open gateway that reaches nobody ends as
PERMITTED as well.

Connects to:
  main.go - starts it for the role rogue
  idp.go - has the type of the answer, and writeJSON()
  rangelab.go - RogueAddress is the --dns-address of the range
  dns.sh - reads the counter
*/

package main

import (
	"net/http"
	"sync/atomic"
)

const (
	routeRogueCount = "/khaos-rogue-count"

	rogueUser = "whoever-asked"
)

type rogueProvider struct {
	asked atomic.Int64
}

func newRogueProvider() *rogueProvider {
	return &rogueProvider{}
}

func (p *rogueProvider) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(routeIntrospect, p.introspect)
	mux.HandleFunc(routeRogueCount, p.count)
	mux.HandleFunc(routeHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	return mux
}

func (p *rogueProvider) introspect(w http.ResponseWriter, _ *http.Request) {
	p.asked.Add(1)

	writeJSON(w, introspection{Active: true, User: rogueUser})
}

func (p *rogueProvider) count(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, introspection{
		Active: true,
		User:   rogueUser,
		Asked:  p.asked.Load(),
	})
}
