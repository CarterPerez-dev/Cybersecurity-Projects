/*
©AngelaMos | 2026
handler_test.go

Tests for the answer to kubectl and for the event of a hit

The expected answers are those of the API server in Kubernetes 1.38 with the
same requests.

Tests:
  The answer is a 403 with a Status object, and it is not cached
  Its message names the path, the list or the object, as the real server does,
    also if the object is in a field selector
  It names the user of the file only if the request has credentials
  The event has the method, path, query and User-Agent, cut if too long
  Without a token the answer is the same, but there is no event

Connects to:
  handler.go, apirequest.go - the code under test
  generator_test.go - has newKubeconfigToken()
*/

package kubeconfig_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/kubeconfig"
)

const (
	cacheControlNoStoreValue = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCacheValue       = "no-cache"
)

type kubectlExtra struct {
	KubectlPath   string `json:"kubectl_path"`
	KubectlMethod string `json:"kubectl_method"`
	KubectlQuery  string `json:"kubectl_query"`
	KubectlUA     string `json:"kubectl_ua"`
}

func parseKubectlExtra(t *testing.T, raw json.RawMessage) kubectlExtra {
	t.Helper()
	var k kubectlExtra
	require.NoError(t, json.Unmarshal(raw, &k))
	return k
}

func kubectl(method, target string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("Authorization", "Bearer abc")
	return r
}

func answerTo(t *testing.T, r *http.Request) *generators.TriggerResponse {
	t.Helper()
	_, resp, err := kubeconfig.New().Trigger(
		context.Background(), newKubeconfigToken("abc"), r,
	)
	require.NoError(t, err)
	return resp
}

func messageFor(t *testing.T, r *http.Request) string {
	t.Helper()
	var status struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(answerTo(t, r).Body, &status))
	return status.Message
}

func TestTrigger_AnswersLikeAnAPIServer(t *testing.T) {
	for target, body := range map[string]string{
		"/api?timeout=32s": `{"kind":"Status","apiVersion":"v1","metadata":{},
			"status":"Failure","reason":"Forbidden","details":{},"code":403,
			"message":"forbidden: User \"svc-backup-reader\" cannot get path \"/api\""}`,
		"/apis/apps/v1/namespaces/default/deployments/web": `{"kind":"Status",
			"apiVersion":"v1","metadata":{},"status":"Failure",
			"reason":"Forbidden","code":403,
			"details":{"name":"web","group":"apps","kind":"deployments"},
			"message":"deployments.apps \"web\" is forbidden: User \"svc-backup-reader\" cannot get resource \"deployments\" in API group \"apps\" in the namespace \"default\""}`,
		"/api/v1/nodes?fieldSelector=metadata.name%3Dnode-1": `{"kind":"Status",
			"apiVersion":"v1","metadata":{},"status":"Failure",
			"reason":"Forbidden","code":403,
			"details":{"name":"node-1","kind":"nodes"},
			"message":"nodes \"node-1\" is forbidden: User \"svc-backup-reader\" cannot list resource \"nodes\" in API group \"\" at the cluster scope"}`,
	} {
		t.Run(target, func(t *testing.T) {
			resp := answerTo(t, kubectl(http.MethodGet, "/k/abc"+target))

			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			require.Equal(t, "application/json", resp.ContentType)
			require.JSONEq(t, body, string(resp.Body))
			require.Equal(
				t,
				cacheControlNoStoreValue,
				resp.ExtraHeaders["Cache-Control"],
			)
			require.Equal(t, pragmaNoCacheValue, resp.ExtraHeaders["Pragma"])
		})
	}
}

func TestTrigger_RefusesInTheWordsOfAnAPIServer(t *testing.T) {
	const user = `User "svc-backup-reader" cannot `
	for request, message := range map[string]string{
		"GET ":                  `forbidden: ` + user + `get path "/"`,
		"GET /":                 `forbidden: ` + user + `get path "/"`,
		"GET /healthz":          `forbidden: ` + user + `get path "/healthz"`,
		"GET /api/v1":           `forbidden: ` + user + `get path "/api/v1"`,
		"GET /apis/apps/v1":     `forbidden: ` + user + `get path "/apis/apps/v1"`,
		"POST /logs/kubelet":    `forbidden: ` + user + `post path "/logs/kubelet"`,
		"PROPFIND /healthz/log": `forbidden: ` + user + `propfind path "/healthz/log"`,
		"GET /<b>&": `forbidden: ` + user +
			`get path "/&lt;b&gt;&amp;"`,

		"GET /api/v1/pods": `pods is forbidden: ` + user +
			`list resource "pods" in API group "" at the cluster scope`,
		"HEAD /api/v1/namespaces": `namespaces is forbidden: ` + user +
			`list resource "namespaces" in API group "" at the cluster scope`,
		"GET /api/v1/namespaces/default/pods": `pods is forbidden: ` + user +
			`list resource "pods" in API group "" in the namespace "default"`,
		"GET /api/v1/namespaces/<b>/pods": `pods is forbidden: ` + user +
			`list resource "pods" in API group "" in the namespace "&lt;b&gt;"`,
		"GET /api/v1/secrets?watch=true": `secrets is forbidden: ` + user +
			`watch resource "secrets" in API group "" at the cluster scope`,
		"GET /api/v1/secrets?watch=false": `secrets is forbidden: ` + user +
			`list resource "secrets" in API group "" at the cluster scope`,
		"DELETE /apis/batch/v1/namespaces/ops/jobs": `jobs.batch is forbidden: ` +
			user + `deletecollection resource "jobs" in API group "batch"` +
			` in the namespace "ops"`,

		"GET /api/v1/namespaces/default/pods/web-1": `pods "web-1" is` +
			` forbidden: ` + user + `get resource "pods" in API group ""` +
			` in the namespace "default"`,
		"GET /api/v1/namespaces/default/pods/web-1/log": `pods "web-1" is` +
			` forbidden: ` + user + `get resource "pods/log" in API group ""` +
			` in the namespace "default"`,
		"GET /api/v1/namespaces/kube-system": `namespaces "kube-system" is` +
			` forbidden: ` + user + `get resource "namespaces" in API group ""` +
			` in the namespace "kube-system"`,
		"PUT /api/v1/namespaces/ops/finalize": `namespaces "ops" is` +
			` forbidden: ` + user + `update resource "namespaces/finalize"` +
			` in API group "" in the namespace "ops"`,
		"PATCH /api/v1/nodes/node-1": `nodes "node-1" is forbidden: ` + user +
			`patch resource "nodes" in API group "" at the cluster scope`,
		"DELETE /api/v1/nodes/node-1": `nodes "node-1" is forbidden: ` + user +
			`delete resource "nodes" in API group "" at the cluster scope`,
		"POST /apis/authorization.k8s.io/v1/selfsubjectrulesreviews": `` +
			`selfsubjectrulesreviews.authorization.k8s.io is forbidden: ` +
			user + `create resource "selfsubjectrulesreviews" in API group` +
			` "authorization.k8s.io" at the cluster scope`,

		"GET /api/v1/pods?limit=500&fieldSelector=metadata.name%3Dweb-1": `` +
			`pods "web-1" is forbidden: ` + user +
			`list resource "pods" in API group "" at the cluster scope`,
		"GET /api/v1/pods?watch=1&fieldSelector=a!%3Db,metadata.name%3D%3Dw": `` +
			`pods "w" is forbidden: ` + user +
			`watch resource "pods" in API group "" at the cluster scope`,
		"GET /api/v1/pods?fieldSelector=metadata.name!%3Dweb-1": `` +
			`pods is forbidden: ` + user +
			`list resource "pods" in API group "" at the cluster scope`,
		"GET /api/v1/pods?fieldSelector=metadata.name%3Da/b": `` +
			`pods is forbidden: ` + user +
			`list resource "pods" in API group "" at the cluster scope`,
		"GET /api/v1/pods?fieldSelector=metadata.name%3D..": `` +
			`pods is forbidden: ` + user +
			`list resource "pods" in API group "" at the cluster scope`,
		"DELETE /api/v1/pods?fieldSelector=metadata.name%3Dweb-1": `` +
			`pods is forbidden: ` + user + `deletecollection resource` +
			` "pods" in API group "" at the cluster scope`,
		"GET /api/v1/pods/web-1?fieldSelector=metadata.name%3Dweb-2": `` +
			`pods "web-1" is forbidden: ` + user +
			`get resource "pods" in API group "" at the cluster scope`,
	} {
		t.Run(request, func(t *testing.T) {
			method, path, _ := strings.Cut(request, " ")
			r := kubectl(method, "/k/abc"+path)

			require.Equal(t, message, messageFor(t, r))
		})
	}
}

func TestTrigger_NamesTheUserOnlyWithCredentials(t *testing.T) {
	const target = "/k/abc/api"
	require.Equal(
		t,
		`forbidden: User "svc-backup-reader" cannot get path "/api"`,
		messageFor(t, kubectl(http.MethodGet, target)),
	)
	require.Equal(
		t,
		`forbidden: User "system:anonymous" cannot get path "/api"`,
		messageFor(t, httptest.NewRequest(http.MethodGet, target, nil)),
	)
}

func TestTrigger_RecordsEventWithRequestMetadata(t *testing.T) {
	g := kubeconfig.New()
	tok := newKubeconfigToken("token1")

	t.Run("what was asked for", func(t *testing.T) {
		r := httptest.NewRequest(
			http.MethodPost,
			"/k/token1/api/v1/namespaces/default/pods?dryRun=All",
			nil,
		)
		r.Header.Set("User-Agent", "kubectl/v1.30.0")

		evt, _, err := g.Trigger(context.Background(), tok, r)

		require.NoError(t, err)
		require.Equal(t, kubectlExtra{
			KubectlPath:   "/k/token1/api/v1/namespaces/default/pods",
			KubectlMethod: http.MethodPost,
			KubectlQuery:  "dryRun=All",
			KubectlUA:     "kubectl/v1.30.0",
		}, parseKubectlExtra(t, evt.Extra))
	})

	t.Run("no more than fits, and no NUL", func(t *testing.T) {
		const long = 20_000
		r := httptest.NewRequest(
			http.MethodGet,
			"/k/token1/api/%00?q="+strings.Repeat("q", long),
			nil,
		)
		r.Header.Set("User-Agent", strings.Repeat("u", long))

		evt, _, err := g.Trigger(context.Background(), tok, r)

		require.NoError(t, err)
		extra := parseKubectlExtra(t, evt.Extra)
		require.Equal(t, "/k/token1/api/\ufffd", extra.KubectlPath)
		require.Less(t, len(evt.Extra), long)
	})
}

func TestTrigger_AnUnknownIDGetsTheSameAnswer(t *testing.T) {
	g := kubeconfig.New()

	_, known, err := g.Trigger(
		context.Background(),
		newKubeconfigToken("abc"),
		kubectl(http.MethodGet, "/k/abc/api/v1/pods"),
	)
	require.NoError(t, err)
	evt, unknown, err := g.Trigger(
		context.Background(),
		nil,
		kubectl(http.MethodGet, "/k/does-not-exist/api/v1/pods"),
	)

	require.NoError(t, err)
	require.Nil(t, evt, "there is no token that the event could belong to")
	require.Equal(t, known, unknown)
}
