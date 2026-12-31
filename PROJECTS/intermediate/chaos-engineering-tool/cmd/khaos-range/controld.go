/*
©AngelaMos | 2026
controld.go

A small server with the policy and the rules of the control gateway

Both say the same: refuse a credential that has the word flagged in it. One
container serves both, and they still are two dependencies, because the gateway
has an address of its own for each, and khaos's proxy stands in front of one.

Connects to:
  main.go - starts it for the role controld
  controlgateway.go - fetches both, and gives flagged credentials no budget
  idp.go - has writeJSON()
  rangelab.go - finds the container as the upstream of khaos's proxy
*/

package main

import (
	"net/http"
)

const (
	routePolicyDocument = "/policy"
	routeRuleSet        = "/rules"

	flaggedMarker = "flagged"
)

type controlBackend struct{}

func newControlBackend() *controlBackend {
	return &controlBackend{}
}

type policyDocument struct {
	Deny []string `json:"deny"`
}

type ruleSet struct {
	Match []string `json:"match"`
}

func (b *controlBackend) routes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc(routeAlive, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(routeHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc(routePolicyDocument, func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		writeJSON(w, policyDocument{Deny: []string{flaggedMarker}})
	})

	mux.HandleFunc(routeRuleSet, func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		writeJSON(w, ruleSet{Match: []string{flaggedMarker}})
	})

	return mux
}
