/*
©AngelaMos | 2026
login.go

Extracts login attempts from requests to the HTTP honeypot

Reads HTTP Basic credentials on any page, the fields of the two fake
login forms, and the arguments of WordPress XML-RPC calls, which need a
username and a password each. One system.multicall request can try a
whole list of passwords. Its body is read token by token, because a
long list is cut off at the capture limit and never closes its tags.

A form login counts as successful if the page sent the browser on, and
a Basic login if the page was served. XML-RPC always answers a fault.
*/

package httpd

import (
	"bytes"
	"encoding/xml"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

const (
	wpLoginPattern = "/wp-login.php"
	xmlRPCPattern  = "/xmlrpc.php"
)

type login struct {
	method   string
	username string
	password string
	granted  bool
}

type loginForm struct {
	username string
	password string
}

var phpMyAdminForm = loginForm{"pma_username", "pma_password"}

var loginForms = map[string]loginForm{
	wpLoginPattern: {"log", "pwd"},
	"/phpmyadmin/": phpMyAdminForm,
	"/pma/":        phpMyAdminForm,
	"/phpMyAdmin/": phpMyAdminForm,
}

var rpcUsernameArgument = map[string]int{
	"wp.getUsersBlogs":      0,
	"wp.getAuthors":         1,
	"wp.getCategories":      1,
	"wp.getOptions":         1,
	"wp.getPosts":           1,
	"wp.getProfile":         1,
	"wp.getUsers":           1,
	"wp.newPost":            1,
	"wp.uploadFile":         1,
	"metaWeblog.newPost":    1,
	"blogger.getUsersBlogs": 1,
}

func submittedLogins(
	r *http.Request, body []byte, status int,
) []login {
	var logins []login

	if username, password, ok := r.BasicAuth(); ok {
		logins = append(logins, login{
			method:   "basic",
			username: username,
			password: password,
			granted:  status < http.StatusBadRequest,
		})
	}

	if form, ok := loginForms[r.Pattern]; ok {
		fields := submittedFields(r, body)
		if fields.Has(form.username) || fields.Has(form.password) {
			logins = append(logins, login{
				method:   "form",
				username: fields.Get(form.username),
				password: fields.Get(form.password),
				granted:  status == http.StatusFound,
			})
		}
	}

	if r.Pattern == xmlRPCPattern {
		logins = append(logins, rpcLogins(body)...)
	}

	return logins
}

func submittedFields(r *http.Request, body []byte) url.Values {
	fields := parseForm(r.URL.RawQuery)

	kind, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch kind {
	case "application/x-www-form-urlencoded":
		maps.Copy(fields, parseForm(string(body)))
	case "multipart/form-data":
		form, err := multipart.NewReader(
			bytes.NewReader(body), params["boundary"],
		).ReadForm(maxBodyCapture)
		if err == nil {
			maps.Copy(fields, form.Value)
		}
	}
	return fields
}

func rpcLogins(body []byte) []login {
	const methodName = "methodName"

	var logins []login
	var method string
	var arguments []string
	finishCall := func() {
		first, known := rpcUsernameArgument[method]
		if known && len(arguments) > first+1 {
			logins = append(logins, login{
				method:   "xmlrpc",
				username: arguments[first],
				password: arguments[first+1],
			})
		}
		arguments = nil
	}

	var member, text string
	isLeaf := false
	decoder := newLenientDecoder(body)
	for {
		token, err := decoder.Token()
		if err != nil {
			finishCall()
			return logins
		}

		switch token := token.(type) {
		case xml.StartElement:
			isLeaf, text = true, ""

		case xml.CharData:
			text += string(token)

		case xml.EndElement:
			if !isLeaf {
				continue
			}
			isLeaf = false

			switch {
			case token.Name.Local == "name":
				member = text
			case token.Name.Local == methodName, member == methodName:
				finishCall()
				method, member = strings.TrimSpace(text), ""
			default:
				arguments = append(arguments, text)
			}
		}
	}
}

func newLenientDecoder(body []byte) *xml.Decoder {
	decoder := xml.NewDecoder(bytes.NewReader(
		bytes.ToValidUTF8(body, []byte("\uFFFD")),
	))
	decoder.Strict = false
	decoder.CharsetReader = func(
		_ string, input io.Reader,
	) (io.Reader, error) {
		return input, nil
	}
	return decoder
}
