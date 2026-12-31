/*
©AngelaMos | 2026
daemon.go

A stand-in for the Docker daemon, for tests that must not touch a real one

It answers the API calls that khaos makes, from containers that exist only in
memory. Three habits of the real daemon have to stay, because tests are about
them: a change goes on after its client has left (Settle waits for it), a
container with AutoRemove disappears when it stops, and an address that nobody
pinned is the lowest free one.

Key exports:
  Daemon - Serve() starts it, and Calls() lists the requests it got
  Container, ContainerID - Make a running container with consent, and an ID
  ID, Network - The ID of the daemon, and the network of those containers

Connects to:
  client.go (dockerx) - khaos's own client, which the tests connect to it
  daemon_test.go (run), disconnect_test.go - need the habits above
  recovery_test.go (cli), preflight_test.go, signals_test.go - run khaos with it
*/

package dockertest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
)

const (
	ID      = "daemon-under-test"
	Network = "app_default"

	apiVersion   = "1.51"
	consentLabel = "khaos.target"
	consentValue = "true"
	idLength     = 64
	firstAddress = "172.22.0.2"
	pathStat     = "X-Docker-Container-Path-Stat"
	noContainer  = "No such container: %s"
	nameTaken    = "the container name %q is already in use"
	imageEnv     = "PATH=/usr/bin"
)

type Daemon struct {
	Before func(change string)

	mu         sync.Mutex
	containers []*container.InspectResponse
	files      map[string]container.PathStat
	calls      []string
	serial     int
	pending    sync.WaitGroup
}

func ContainerID(character string) string {
	return strings.Repeat(character, idLength)
}

func Container(
	id, name string,
	edits ...func(*container.InspectResponse),
) *container.InspectResponse {
	out := &container.InspectResponse{
		ID:    id,
		Name:  "/" + name,
		Image: "sha256:" + id,
		State: running(),
		Config: &container.Config{
			Image:  name + ":latest",
			Labels: map[string]string{consentLabel: consentValue},
		},
		HostConfig: &container.HostConfig{NetworkMode: Network},
		NetworkSettings: &container.NetworkSettings{
			Networks: map[string]*network.EndpointSettings{Network: {}},
		},
	}

	for _, edit := range edits {
		edit(out)
	}

	return out
}

func (d *Daemon) Serve(t testing.TB) string {
	t.Helper()

	server := httptest.NewServer(d.routes())
	t.Cleanup(server.Close)

	return server.URL
}

func (d *Daemon) Add(added ...*container.InspectResponse) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, each := range added {
		d.containers = append(d.containers, each)
		d.attachAll(each)
	}
}

func (d *Daemon) Drop(ref string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.drop(d.find(ref))
}

func (d *Daemon) Stat(file string, stat container.PathStat) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.files == nil {
		d.files = map[string]container.PathStat{}
	}
	d.files[file] = stat
}

func (d *Daemon) Settle() {
	d.pending.Wait()
}

func (d *Daemon) Find(ref string) (container.InspectResponse, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if found := d.find(ref); found != nil {
		return *found, true
	}

	return container.InspectResponse{}, false
}

func (d *Daemon) Running(ref string) bool {
	found, ok := d.Find(ref)

	return ok && found.State.Running
}

func (d *Daemon) Calls(fragment string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()

	out := []string{}
	for _, call := range d.calls {
		if strings.Contains(call, fragment) {
			out = append(out, call)
		}
	}

	return out
}

func (d *Daemon) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/_ping", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /info", info)
	mux.HandleFunc("GET /images/", image)
	mux.HandleFunc("GET /containers/json", d.reading(d.list))

	for route, answer := range map[string]http.HandlerFunc{
		"GET /containers/{ref}/json":     d.reading(d.on(inspect)),
		"HEAD /containers/{ref}/archive": d.reading(d.on(d.archive)),
		"DELETE /containers/{ref}":       d.finishing(d.on(d.remove)),
		"POST /containers/{ref}/start":   d.finishing(d.on(d.start)),
		"POST /containers/{ref}/stop":    d.finishing(d.on(d.stop)),
		"POST /containers/{ref}/pause":   d.finishing(d.on(freeze(true))),
		"POST /containers/{ref}/unpause": d.finishing(d.on(freeze(false))),
		"POST /containers/{ref}/rename":  d.finishing(d.on(rename)),
		"POST /containers/create":        d.finishing(d.create),
		"POST /networks/{net}/{change}":  d.finishing(d.rewire),
	} {
		mux.HandleFunc(route, answer)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("API-Version", apiVersion)
		w.Header().Set("Content-Type", "application/json")
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/v"+apiVersion)

		d.mu.Lock()
		d.calls = append(d.calls, r.Method+" "+r.URL.RequestURI())
		d.mu.Unlock()

		mux.ServeHTTP(w, r)
	})
}

func (d *Daemon) reading(read http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		read(w, r)
	}
}

func (d *Daemon) finishing(change http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))

		answer := httptest.NewRecorder()
		done := make(chan struct{})

		d.pending.Go(func() {
			defer close(done)
			if d.Before != nil {
				d.Before(path.Base(r.URL.Path))
			}
			d.reading(change)(answer, r)
		})

		select {
		case <-done:
			w.WriteHeader(answer.Code)
			_, _ = w.Write(answer.Body.Bytes())
		case <-r.Context().Done():
		}
	}
}

type containerHandler func(
	http.ResponseWriter, *http.Request, *container.InspectResponse,
)

func (d *Daemon) on(answer containerHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ref := r.PathValue("ref")
		if found := d.find(ref); found != nil {
			answer(w, r, found)
			return
		}
		refuse(w, http.StatusNotFound, noContainer, ref)
	}
}

func info(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, map[string]string{"ID": ID})
}

func image(w http.ResponseWriter, _ *http.Request) {
	reply(w, http.StatusOK, map[string]any{
		"Config": map[string]any{"Env": []string{imageEnv}},
	})
}

func (d *Daemon) list(w http.ResponseWriter, r *http.Request) {
	wanted := labelFilters(r)
	out := []container.Summary{}

	for _, each := range d.containers {
		if !carries(each.Config.Labels, wanted) {
			continue
		}

		summary := container.Summary{
			ID: each.ID, Names: []string{each.Name}, ImageID: each.Image,
			Labels: each.Config.Labels, State: each.State.Status,
			Mounts: each.Mounts,
		}
		summary.HostConfig.NetworkMode = string(each.HostConfig.NetworkMode)
		out = append(out, summary)
	}

	reply(w, http.StatusOK, out)
}

func inspect(
	w http.ResponseWriter,
	_ *http.Request,
	c *container.InspectResponse,
) {
	reply(w, http.StatusOK, c)
}

func (d *Daemon) archive(
	w http.ResponseWriter,
	r *http.Request,
	_ *container.InspectResponse,
) {
	stat, found := d.files[r.URL.Query().Get("path")]
	if !found {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	raw, _ := json.Marshal(stat)
	w.Header().Set(pathStat, base64.StdEncoding.EncodeToString(raw))
}

func (d *Daemon) create(w http.ResponseWriter, r *http.Request) {
	var sent container.CreateRequest
	if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
		refuse(w, http.StatusBadRequest, "%v", err)
		return
	}

	name := r.URL.Query().Get("name")
	if d.find(name) != nil {
		refuse(w, http.StatusConflict, nameTaken, name)
		return
	}

	d.serial++
	created := &container.InspectResponse{
		ID:         fmt.Sprintf("%0*x", idLength, d.serial),
		Name:       "/" + name,
		Image:      sent.Image,
		State:      &container.State{Status: container.StateCreated},
		Config:     sent.Config,
		HostConfig: sent.HostConfig,
		NetworkSettings: &container.NetworkSettings{
			Networks: sent.NetworkingConfig.EndpointsConfig,
		},
	}
	d.containers = append(d.containers, created)

	reply(w, http.StatusCreated, map[string]string{"Id": created.ID})
}

func (d *Daemon) start(
	w http.ResponseWriter,
	_ *http.Request,
	c *container.InspectResponse,
) {
	if c.State.Running {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	c.State = running()
	d.attachAll(c)
	w.WriteHeader(http.StatusNoContent)
}

func (d *Daemon) stop(
	w http.ResponseWriter,
	_ *http.Request,
	c *container.InspectResponse,
) {
	if !c.State.Running {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	c.State = &container.State{Status: container.StateExited}
	d.attachAll(c)
	if c.HostConfig.AutoRemove {
		d.drop(c)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (d *Daemon) remove(
	w http.ResponseWriter,
	_ *http.Request,
	c *container.InspectResponse,
) {
	d.drop(c)
	w.WriteHeader(http.StatusNoContent)
}

func freeze(frozen bool) containerHandler {
	return func(
		w http.ResponseWriter,
		_ *http.Request,
		c *container.InspectResponse,
	) {
		state := *c.State
		state.Paused = frozen
		c.State = &state
		w.WriteHeader(http.StatusNoContent)
	}
}

func rename(
	w http.ResponseWriter,
	r *http.Request,
	c *container.InspectResponse,
) {
	c.Name = "/" + r.URL.Query().Get("name")
	w.WriteHeader(http.StatusNoContent)
}

func (d *Daemon) rewire(w http.ResponseWriter, r *http.Request) {
	var sent network.ConnectRequest
	_ = json.NewDecoder(r.Body).Decode(&sent)

	found := d.find(sent.Container)
	if found == nil {
		refuse(w, http.StatusNotFound, noContainer, sent.Container)
		return
	}

	name := r.PathValue("net")
	if r.PathValue("change") == "connect" {
		d.attach(found, name, sent.EndpointConfig)
		return
	}
	delete(found.NetworkSettings.Networks, name)
}

func (d *Daemon) attachAll(c *container.InspectResponse) {
	for name, settings := range c.NetworkSettings.Networks {
		d.attach(c, name, settings)
	}
}

func (d *Daemon) attach(
	c *container.InspectResponse,
	name string,
	wanted *network.EndpointSettings,
) {
	endpoint := &network.EndpointSettings{}
	if wanted != nil {
		endpoint = wanted.Copy()
	}
	endpoint.EndpointID, endpoint.IPAddress = "", netip.Addr{}
	c.NetworkSettings.Networks[name] = endpoint

	if !c.State.Running {
		return
	}

	d.serial++
	endpoint.EndpointID = fmt.Sprintf("endpoint-%d", d.serial)
	if ipam := endpoint.IPAMConfig; ipam != nil &&
		ipam.IPv4Address.IsValid() {
		endpoint.IPAddress = ipam.IPv4Address
		return
	}
	endpoint.IPAddress = d.lowestFree(name)
}

func (d *Daemon) lowestFree(name string) netip.Addr {
	taken := map[netip.Addr]bool{}
	for _, each := range d.containers {
		if endpoint := each.NetworkSettings.Networks[name]; endpoint != nil {
			taken[endpoint.IPAddress] = true
		}
	}

	address := netip.MustParseAddr(firstAddress)
	for taken[address] {
		address = address.Next()
	}

	return address
}

func (d *Daemon) find(ref string) *container.InspectResponse {
	for _, each := range d.containers {
		if ref != "" && (each.Name == "/"+ref ||
			strings.HasPrefix(each.ID, ref)) {
			return each
		}
	}

	return nil
}

func (d *Daemon) drop(gone *container.InspectResponse) {
	d.containers = slices.DeleteFunc(
		d.containers,
		func(each *container.InspectResponse) bool { return each == gone },
	)
}

func running() *container.State {
	return &container.State{Running: true, Status: container.StateRunning}
}

func labelFilters(r *http.Request) []string {
	var filters map[string]map[string]bool
	_ = json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters)

	out := make([]string, 0, len(filters["label"]))
	for wanted := range filters["label"] {
		out = append(out, wanted)
	}

	return out
}

func carries(labels map[string]string, wanted []string) bool {
	for _, each := range wanted {
		key, value, valued := strings.Cut(each, "=")
		held, carried := labels[key]
		if !carried || (valued && held != value) {
			return false
		}
	}

	return true
}

func refuse(
	w http.ResponseWriter,
	status int,
	format string,
	args ...any,
) {
	reply(w, status, map[string]string{
		"message": fmt.Sprintf(format, args...),
	})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
