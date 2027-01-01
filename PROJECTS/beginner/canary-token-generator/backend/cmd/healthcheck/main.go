/*
©AngelaMos | 2026
main.go

Health check for the production image, which has no shell and no curl

Exits with 0 if /healthz answers with a 2xx status within two seconds, and with
1 if not. It always asks port 8080, whatever PORT says, so a backend on another
port would count as unhealthy.

Connects to:
  handler.go (health) - answers /healthz
  canary.prod.dockerfile - builds it into the image
  compose.yml - runs it every ten seconds
*/

package main

import (
	"net/http"
	"os"
	"time"
)

const (
	healthURL  = "http://127.0.0.1:8080/healthz"
	httpDialTO = 2 * time.Second
)

func main() {
	os.Exit(run())
}

func run() int {
	client := &http.Client{Timeout: httpDialTO}
	resp, err := client.Get(healthURL)
	if err != nil {
		return 1
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // healthcheck binary; close error not actionable
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 1
	}
	return 0
}
