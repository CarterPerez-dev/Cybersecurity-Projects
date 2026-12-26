/*
©AngelaMos | 2026
routes.go

Finds the page that answers a request

The router of net/http is not used, because it answers some requests on
its own, in words that give away a Go server. Scanners send exactly
those: a path with two slashes or with .. in it, a CONNECT that looks
for an open proxy, and a directory without its final slash.
*/

package httpd

import (
	"net/http"
	"regexp"
	"strings"
)

const allowedMethods = "GET,POST,OPTIONS,HEAD"

var repeatedSlashes = regexp.MustCompile(`/{2,}`)

var pages = map[string]http.HandlerFunc{
	"/":            handleWelcome,
	"/robots.txt":  handleRobots,
	wpLoginPattern: handleWPLogin,
	xmlRPCPattern:  handleXMLRPC,
}

var directories = map[string]http.HandlerFunc{
	"/phpMyAdmin/": handlePMA,
	"/phpmyadmin/": handlePMA,
	"/pma/":        handlePMA,
	"/wp-admin/":   handleWPAdmin,
}

func route(r *http.Request) (pattern string, page http.HandlerFunc) {
	switch r.Method {
	case http.MethodConnect, http.MethodTrace:
		return "", handleRefusedMethod
	case http.MethodOptions:
		return "", handleOptions
	}

	path := repeatedSlashes.ReplaceAllString(r.URL.Path, "/")
	if page, ok := pages[path]; ok {
		return path, page
	}
	if trap, ok := traps[path]; ok {
		return path, trap
	}
	for directory, page := range directories {
		if strings.HasPrefix(path+"/", directory) {
			return directory, page
		}
	}
	return "", handleNotFound
}

func handleOptions(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Allow", allowedMethods)
}

func handleRefusedMethod(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Allow", allowedMethods)
	refuse(w, r, http.StatusMethodNotAllowed)
}

func handleNotFound(w http.ResponseWriter, r *http.Request) {
	refuse(w, r, http.StatusNotFound)
}

func handleForbidden(w http.ResponseWriter, r *http.Request) {
	refuse(w, r, http.StatusForbidden)
}
