/*
©AngelaMos | 2026
dockertest.go

Fake Docker daemon for tests

Serves the read-only endpoints docksec calls (ping, info, image history,
and listing and inspecting containers and images) from values a test
sets, over a loopback port. Every request passes through the real SDK
client, so tests cover the path a scan takes without needing a Docker
host.

A fake that answers more than it was asked hides mistakes in the request.
Like Docker, this one lists only running containers unless the request says
all, and it does not know a container by the ID of an image. A container
without a state was created and never started.

Key exports:
  Daemon - the fake daemon and the state it reports
  Daemon.RunTests - serves the API while a package's tests run
  Daemon.Reset - back to a hardened daemon with nothing on it, and with
the registries every daemon trusts by default
  Daemon.Stop - every request fails until the next Reset
  Daemon.BlockInfo - /info is refused, which socket proxies do by default

Connects to:
  docker/client.go - NewClient reads DOCKER_HOST, which RunTests sets
*/

package dockertest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/api/types/system"
	"github.com/moby/moby/client"
)

type Daemon struct {
	mu            sync.Mutex
	isStopped     bool
	isInfoBlocked bool
	info          system.Info
	containers    []container.InspectResponse
	images        []image.InspectResponse
	histories     map[string][]image.HistoryResponseItem
	failures      map[string]int
	historyErrors map[string]int
	onInspect     func()
}

func (d *Daemon) RunTests(m *testing.M) int {
	d.Reset()
	server := httptest.NewServer(d.routes())
	defer server.Close()

	for _, name := range []string{
		client.EnvTLSVerify,
		client.EnvOverrideCertPath,
		client.EnvOverrideAPIVersion,
	} {
		_ = os.Unsetenv(name)
	}
	_ = os.Setenv(
		client.EnvOverrideHost,
		"tcp://"+server.Listener.Addr().String(),
	)

	return m.Run()
}

func (d *Daemon) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.info = system.Info{
		ID:                 "fake-daemon",
		LiveRestoreEnabled: true,
		LoggingDriver:      "json-file",
		CgroupDriver:       "systemd",
		SecurityOptions: []string{
			"name=apparmor",
			"name=seccomp,profile=builtin",
			"name=userns",
			"name=cgroupns",
		},
		RegistryConfig: &registry.ServiceConfig{
			InsecureRegistryCIDRs: []netip.Prefix{
				netip.MustParsePrefix("::1/128"),
				netip.MustParsePrefix("127.0.0.0/8"),
			},
			IndexConfigs: map[string]*registry.IndexInfo{
				"docker.io": {
					Name:     "docker.io",
					Secure:   true,
					Official: true,
				},
			},
		},
	}
	d.isStopped = false
	d.isInfoBlocked = false
	d.containers = nil
	d.images = nil
	d.histories = make(map[string][]image.HistoryResponseItem)
	d.failures = make(map[string]int)
	d.historyErrors = make(map[string]int)
	d.onInspect = func() {}
}

func (d *Daemon) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.isStopped = true
}

func (d *Daemon) BlockInfo() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.isInfoBlocked = true
}

func (d *Daemon) ChangeInfo(change func(info *system.Info)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	change(&d.info)
}

func (d *Daemon) AddContainer(ctr container.InspectResponse) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.containers = append(d.containers, ctr)
}

func (d *Daemon) AddImage(img image.InspectResponse) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.images = append(d.images, img)
}

func (d *Daemon) AddHistory(imageID string, createdBy ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, step := range createdBy {
		d.histories[imageID] = append(
			d.histories[imageID],
			image.HistoryResponseItem{CreatedBy: step},
		)
	}
}

func (d *Daemon) FailInspect(id string, status int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failures[id] = status
}

func (d *Daemon) FailHistory(imageID string, status int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.historyErrors[imageID] = status
}

func (d *Daemon) OnInspect(hook func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onInspect = hook
}

func (d *Daemon) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(
		"GET /_ping",
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Api-Version", client.MaxAPIVersion)
			w.WriteHeader(http.StatusOK)
		},
	)
	mux.HandleFunc("GET /{version}/info", d.showInfo)
	mux.HandleFunc("GET /{version}/containers/json", d.listContainers)
	mux.HandleFunc("GET /{version}/images/json", d.listImages)
	mux.HandleFunc(
		"GET /{version}/containers/{id}/json",
		d.inspect(d.findContainer),
	)
	mux.HandleFunc(
		"GET /{version}/images/{id}/json",
		d.inspect(d.findImage),
	)
	mux.HandleFunc("GET /{version}/images/{id}/history", d.showHistory)

	return d.unlessStopped(mux)
}

func (d *Daemon) unlessStopped(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		isStopped := d.isStopped
		d.mu.Unlock()

		if isStopped {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (d *Daemon) showInfo(w http.ResponseWriter, _ *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.isInfoBlocked {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	reply(w, http.StatusOK, d.info)
}

func (d *Daemon) listContainers(w http.ResponseWriter, r *http.Request) {
	wantsAll, _ := strconv.ParseBool(r.URL.Query().Get("all"))

	d.mu.Lock()
	defer d.mu.Unlock()

	summaries := make([]container.Summary, 0, len(d.containers))
	for _, ctr := range d.containers {
		isRunning := ctr.State != nil && ctr.State.Running
		if !wantsAll && !isRunning {
			continue
		}
		summaries = append(summaries, container.Summary{
			ID:      ctr.ID,
			Names:   []string{ctr.Name},
			Created: unixTime(ctr.Created),
		})
	}
	reply(w, http.StatusOK, summaries)
}

func (d *Daemon) listImages(w http.ResponseWriter, _ *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()

	summaries := make([]image.Summary, 0, len(d.images))
	for _, img := range d.images {
		summaries = append(summaries, image.Summary{
			ID:       img.ID,
			RepoTags: img.RepoTags,
			Created:  unixTime(img.Created),
		})
	}
	reply(w, http.StatusOK, summaries)
}

func (d *Daemon) inspect(find func(id string) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")

		d.mu.Lock()
		hook, status := d.onInspect, d.failures[id]
		object := find(id)
		d.mu.Unlock()

		hook()

		if status == 0 && object == nil {
			status = http.StatusNotFound
		}
		if status != 0 {
			reply(w, status, map[string]string{"message": "inspect " + id})
			return
		}
		reply(w, http.StatusOK, object)
	}
}

func (d *Daemon) showHistory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	d.mu.Lock()
	defer d.mu.Unlock()

	status := d.historyErrors[id]
	if status == 0 && d.findImage(id) == nil {
		status = http.StatusNotFound
	}
	if status != 0 {
		reply(w, status, map[string]string{"message": "history " + id})
		return
	}
	reply(w, http.StatusOK, d.histories[id])
}

func (d *Daemon) findContainer(id string) any {
	for _, ctr := range d.containers {
		if ctr.ID == id {
			return ctr
		}
	}
	return nil
}

func (d *Daemon) findImage(id string) any {
	for _, img := range d.images {
		if img.ID == id {
			return img
		}
	}
	return nil
}

func unixTime(created string) int64 {
	at, err := time.Parse(time.RFC3339, created)
	if err != nil {
		return 0
	}
	return at.Unix()
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
