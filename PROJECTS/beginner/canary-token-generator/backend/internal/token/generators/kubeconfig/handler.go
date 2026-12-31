/*
©AngelaMos | 2026
handler.go

What kubectl gets for an answer when somebody uses the file

Trigger refuses every request with a 403 and a Kubernetes Status object, in the
words of a real API server. A request with credentials comes from the user in
the file, and any other from system:anonymous. The answer is the same without a
token, only without an event, so it does not tell whether an ID is real. The
event has the method, path, query string and User-Agent of the request.

Connects to:
  apirequest.go - finds out what was asked for, and words the refusal
  generator.go - has the Generator type and makes the file
  handler.go (token) - passes on every request under /k/
  realip.go - finds the visitor's address and makes the texts storable
*/

package kubeconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
)

const (
	headerAuthorization = "Authorization"
	headerReferer       = "Referer"
	headerUserAgent     = "User-Agent"
	headerCacheControl  = "Cache-Control"
	headerPragma        = "Pragma"

	cacheControlNoStore = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCache       = "no-cache"
	contentTypeJSON     = "application/json"

	statusKind       = "Status"
	statusAPIVersion = "v1"
	statusFailure    = "Failure"
	statusReason     = "Forbidden"

	anonymousUser = "system:anonymous"

	extraKubectlPath   = "kubectl_path"
	extraKubectlMethod = "kubectl_method"
	extraKubectlQuery  = "kubectl_query"
	extraKubectlUA     = "kubectl_ua"
)

type kubernetesStatus struct {
	Kind       string         `json:"kind"`
	APIVersion string         `json:"apiVersion"`
	Metadata   statusMetadata `json:"metadata"`
	Status     string         `json:"status"`
	Message    string         `json:"message"`
	Reason     string         `json:"reason"`
	Details    statusDetails  `json:"details"`
	Code       int            `json:"code"`
}

type statusMetadata struct{}

type statusDetails struct {
	Name  string `json:"name,omitempty"`
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind,omitempty"`
}

func (g *Generator) Trigger(
	_ context.Context,
	t *token.Token,
	r *http.Request,
) (*event.Event, *generators.TriggerResponse, error) {
	body, err := buildForbiddenBody(r)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"kubeconfig: build forbidden response: %w",
			err,
		)
	}

	resp := &generators.TriggerResponse{
		StatusCode:  http.StatusForbidden,
		ContentType: contentTypeJSON,
		Body:        body,
		ExtraHeaders: map[string]string{
			headerCacheControl: cacheControlNoStore,
			headerPragma:       pragmaNoCache,
		},
	}

	if t == nil {
		return nil, resp, nil
	}

	extra, err := buildKubectlExtra(r)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"kubeconfig: build event extra: %w",
			err,
		)
	}

	evt := &event.Event{
		TokenID:   t.ID,
		SourceIP:  middleware.RealIP(r),
		UserAgent: middleware.OptionalHeader(r.UserAgent()),
		Referer:   middleware.OptionalHeader(r.Header.Get(headerReferer)),
		Extra:     extra,
	}
	return evt, resp, nil
}

func buildForbiddenBody(r *http.Request) ([]byte, error) {
	user := anonymousUser
	if r.Header.Get(headerAuthorization) != "" {
		user = defaultUserName
	}
	asked := readAPIRequest(r)
	body, err := json.Marshal(kubernetesStatus{
		Kind:       statusKind,
		APIVersion: statusAPIVersion,
		Status:     statusFailure,
		Message:    asked.refusalFor(user),
		Reason:     statusReason,
		Details: statusDetails{
			Name:  asked.name,
			Group: asked.group,
			Kind:  asked.resource,
		},
		Code: http.StatusForbidden,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal kubernetes status: %w", err)
	}
	return body, nil
}

func buildKubectlExtra(r *http.Request) (json.RawMessage, error) {
	extra := map[string]string{
		extraKubectlPath:   middleware.StorableText(r.URL.Path),
		extraKubectlMethod: middleware.StorableText(r.Method),
		extraKubectlQuery:  middleware.StorableText(r.URL.RawQuery),
		extraKubectlUA: middleware.StorableText(
			r.Header.Get(headerUserAgent),
		),
	}
	body, err := json.Marshal(extra)
	if err != nil {
		return nil, fmt.Errorf("marshal kubectl extra: %w", err)
	}
	return body, nil
}
