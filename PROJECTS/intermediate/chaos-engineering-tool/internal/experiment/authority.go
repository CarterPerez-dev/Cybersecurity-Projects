/*
©AngelaMos | 2026
authority.go

Revokes a credential at the identity provider, for identity.idp_outage

The token is posted as RFC 7009 says. An authority answers 200 to that even for
a token it does not know, so khaos asks its introspection endpoint (RFC 7662)
before and after. If the credential is still active then, the run is void. If
khaos got no answer, or the credential was inactive before, the verdict says so.

Key exports:
  ParamAuthority, ParamRevokePath, ParamIntrospectPath - Where khaos asks
  ParamClientID, ParamClientSecret - Which client it asks as

Connects to:
  identity.go - calls revokerFrom(), and revoke() in the middle of a run
  configuration.go - keeps ParamClientSecret out of the record
  disclosure.go - keeps a password in the URL out of the errors
*/

package experiment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	ParamAuthority      = "authority"
	ParamRevokePath     = "revoke-path"
	ParamIntrospectPath = "introspect-path"
	ParamClientID       = "client-id"
	ParamClientSecret   = "client-secret"

	usageAuthority      = "khaos's OWN address for the identity provider, which it keeps while the target loses its path to it; this is what makes the revocation real and unreachable at the same time"
	usageRevokePath     = "where below --authority the identity provider revokes a token (RFC 7009)"
	usageIntrospectPath = "where below --authority the identity provider says whether a token is valid (RFC 7662); khaos asks it before and after the revocation, and the verdict says so when it got no answer"
	usageClientID       = "the client khaos revokes as, for an identity provider that does so only for a client it knows"
	usageClientSecret   = "the secret of that client, sent with HTTP basic authentication"

	defaultRevokePath     = "/revoke"
	defaultIntrospectPath = "/introspect"

	formToken  = "token"
	formClient = "client_id"

	headerAccept      = "Accept"
	headerContentType = "Content-Type"
	mimeForm          = "application/x-www-form-urlencoded"
	mimeJSON          = "application/json"

	authorityTimeout = 5 * time.Second
	maxAuthorityBody = 64 << 10

	errAuthority     = "--authority and --%s do not make a URL: %w"
	errRevoke        = "khaos could not revoke the credential at %s: %w"
	errRevokeStatus  = "the authority at %s answered %d when khaos asked it to revoke a credential, so the revocation did not happen; --revoke-path says where its revocation endpoint is, and --client-id with --client-secret which client to ask as"
	errStillActive   = "the authority at %s accepted the revocation and still calls the credential active, so nothing was taken away"
	errAsk           = "asking its introspection endpoint failed: %w"
	errAskStatus     = "its introspection endpoint answered %d"
	caveatUnproven   = "the authority accepted the revocation, and khaos could not confirm that it took effect: %v. An authority accepts a token it does not know in the same way, so make sure that it issued this credential before acting on this verdict"
	caveatNotActive  = "the authority already called the credential inactive before khaos revoked it, which is also its answer about a token it did not issue or will not show to this client. khaos cannot tell whether the revocation changed anything, so make sure that the authority issued this credential before acting on this verdict"
	flagClientID     = "--" + ParamClientID
	flagClientSecret = "--" + ParamClientSecret
)

var (
	errSecretAlone = errors.New(
		flagClientSecret + " needs " + flagClientID + ", because a secret alone does not say which client it belongs to",
	)
	errNobodyToAsk = errors.New("--" + ParamIntrospectPath + " is empty")
	errNoState     = errors.New(
		"its introspection endpoint did not say whether the credential is active",
	)
)

var authorityClient = &http.Client{
	Timeout: authorityTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type revoker struct {
	authority     string
	revokeURL     string
	introspectURL string
	client        string
	secret        string
}

func authorityParams() []Param {
	return []Param{
		{Name: ParamAuthority, Usage: usageAuthority, Required: true},
		{
			Name:     ParamRevokePath,
			Usage:    usageRevokePath,
			Default:  defaultRevokePath,
			Required: true,
		},
		{
			Name:    ParamIntrospectPath,
			Usage:   usageIntrospectPath,
			Default: defaultIntrospectPath,
		},
		{Name: ParamClientID, Usage: usageClientID},
		{Name: ParamClientSecret, Usage: usageClientSecret},
	}
}

func revokerFrom(params *Params) (revoker, error) {
	r := revoker{
		authority: probe.Redacted(params.Get(ParamAuthority)),
		client:    params.Get(ParamClientID),
		secret:    params.Get(ParamClientSecret),
	}
	if r.secret != "" && r.client == "" {
		return revoker{}, errSecretAlone
	}

	var err error
	if r.revokeURL, err = belowAuthority(
		params, ParamRevokePath,
	); err != nil {
		return revoker{}, err
	}
	if r.introspectURL, err = belowAuthority(
		params, ParamIntrospectPath,
	); err != nil {
		return revoker{}, err
	}

	return r, nil
}

func belowAuthority(params *Params, name string) (string, error) {
	path := params.Get(name)
	if path == "" {
		return "", nil
	}

	endpoint, err := url.JoinPath(params.Get(ParamAuthority), path)
	if err != nil {
		return "", fmt.Errorf(errAuthority, name, probe.WithoutURL(err))
	}

	return endpoint, nil
}

func (r revoker) revoke(
	ctx context.Context,
	credential string,
) (string, error) {
	before, unasked := r.active(ctx, credential)

	status, _, err := r.post(ctx, r.revokeURL, credential)
	if err != nil {
		return "", fmt.Errorf(errRevoke, r.authority, err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return "", fmt.Errorf(errRevokeStatus, r.authority, status)
	}

	if unasked != nil {
		return sprintf(caveatUnproven, unasked), nil
	}

	after, err := r.active(ctx, credential)
	if err != nil {
		return sprintf(caveatUnproven, err), nil
	}
	if after {
		return "", fmt.Errorf(errStillActive, r.authority)
	}
	if !before {
		return caveatNotActive, nil
	}

	return "", nil
}

func (r revoker) active(
	ctx context.Context,
	credential string,
) (bool, error) {
	if r.introspectURL == "" {
		return false, errNobodyToAsk
	}

	status, body, err := r.post(ctx, r.introspectURL, credential)
	if err != nil {
		return false, fmt.Errorf(errAsk, err)
	}
	if status != http.StatusOK {
		return false, fmt.Errorf(errAskStatus, status)
	}

	var answer struct {
		Active *bool `json:"active"`
	}
	if err := json.Unmarshal(body, &answer); err != nil ||
		answer.Active == nil {
		return false, errNoState
	}

	return *answer.Active, nil
}

func (r revoker) post(
	ctx context.Context,
	endpoint, credential string,
) (int, []byte, error) {
	form := url.Values{formToken: {credential}}
	if r.secret == "" && r.client != "" {
		form.Set(formClient, r.client)
	}

	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()),
	)
	if err != nil {
		return 0, nil, probe.WithoutURL(err)
	}

	request.Header.Set(headerContentType, mimeForm)
	request.Header.Set(headerAccept, mimeJSON)

	if r.secret != "" {
		request.SetBasicAuth(
			url.QueryEscape(r.client), url.QueryEscape(r.secret),
		)
	}

	response, err := authorityClient.Do(request)
	if err != nil {
		return 0, nil, probe.WithoutURL(err)
	}
	defer func() { _ = response.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxAuthorityBody))

	return response.StatusCode, body, err
}
