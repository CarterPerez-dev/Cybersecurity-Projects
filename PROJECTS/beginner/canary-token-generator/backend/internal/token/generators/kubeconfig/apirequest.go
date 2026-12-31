/*
©AngelaMos | 2026
apirequest.go

Refuses a request in the words of a Kubernetes API server

The server names the path that somebody may not get, unless the path leads to a
resource. Then it names the resource with its group and namespace, and also the
object if there is one. A GET with no object in its path is a list, but its field
selector can name one as well. The rules are from requestinfo.go and errors.go of
k8s.io/apiserver. What is missing here are the old paths with /watch/ or /proxy/
in them, and escaped characters in a selector. And if anything in the query is
wrong, such as limit=abc, the real server does not look at the selector.

Connects to:
  handler.go - Trigger() sends the refusal
*/

package kubeconfig

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

const (
	resourceNamespaces = "namespaces"
	queryWatch         = "watch"
	queryFieldSelector = "fieldSelector"
	fieldObjectName    = "metadata.name"

	verbList  = "list"
	verbWatch = "watch"
)

var (
	partsBeforeResource = map[string]int{"api": 2, "apis": 3}
	namespaceParts      = []string{"status", "finalize"}
	notWatching         = []string{"false", "0"}
	notNames            = []string{".", ".."}

	withoutHTML = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
)

type apiRequest struct {
	path        string
	verb        string
	group       string
	namespace   string
	resource    string
	subresource string
	name        string
}

func readAPIRequest(r *http.Request) apiRequest {
	req := apiRequest{
		path: pathOnServer(r.URL.Path),
		verb: strings.ToLower(r.Method),
	}
	parts := strings.Split(strings.Trim(req.path, "/"), "/")
	before := partsBeforeResource[parts[0]]
	if before == 0 || len(parts) <= before {
		return req
	}
	if before == partsBeforeResource["apis"] {
		req.group = parts[1]
	}
	parts = parts[before:]
	if parts[0] == resourceNamespaces && len(parts) > 1 {
		req.namespace = parts[1]
		if len(parts) > 2 && !slices.Contains(namespaceParts, parts[2]) {
			parts = parts[2:]
		}
	}
	req.resource = parts[0]
	if len(parts) > 1 {
		req.name = parts[1]
	}
	if len(parts) > 2 {
		req.subresource = parts[2]
	}
	req.verb = verbFor(r, req.name)
	if req.verb == verbList || req.verb == verbWatch {
		req.name = selectedName(r.URL.Query().Get(queryFieldSelector))
	}
	return req
}

func selectedName(fieldSelector string) string {
	for term := range strings.SplitSeq(fieldSelector, ",") {
		field, name, _ := strings.Cut(term, "=")
		if field != fieldObjectName {
			continue
		}
		name = strings.TrimPrefix(name, "=")
		if slices.Contains(notNames, name) || strings.ContainsAny(name, "/%") {
			return ""
		}
		return name
	}
	return ""
}

func pathOnServer(urlPath string) string {
	_, idAndPath, _ := strings.Cut(strings.TrimPrefix(urlPath, "/"), "/")
	_, path, _ := strings.Cut(idAndPath, "/")
	return "/" + path
}

func verbFor(r *http.Request, name string) string {
	switch r.Method {
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodPatch:
		return "patch"
	case http.MethodDelete:
		if name == "" {
			return "deletecollection"
		}
		return "delete"
	case http.MethodGet, http.MethodHead:
		switch watch, asked := r.URL.Query()[queryWatch]; {
		case name != "":
			return "get"
		case asked && !slices.Contains(notWatching, strings.ToLower(watch[0])):
			return verbWatch
		default:
			return verbList
		}
	default:
		return ""
	}
}

func (a apiRequest) refusalFor(user string) string {
	if a.resource == "" {
		return "forbidden: " + withoutHTML.Replace(
			fmt.Sprintf("User %q cannot %s path %q", user, a.verb, a.path),
		)
	}
	object := a.resource
	if a.group != "" {
		object += "." + a.group
	}
	if a.name != "" {
		object += fmt.Sprintf(" %q", a.name)
	}
	target := a.resource
	if a.subresource != "" {
		target += "/" + a.subresource
	}
	scope := "at the cluster scope"
	if a.namespace != "" {
		scope = fmt.Sprintf("in the namespace %q", a.namespace)
	}
	return object + " is forbidden: " + withoutHTML.Replace(fmt.Sprintf(
		"User %q cannot %s resource %q in API group %q %s",
		user, a.verb, target, a.group, scope,
	))
}
