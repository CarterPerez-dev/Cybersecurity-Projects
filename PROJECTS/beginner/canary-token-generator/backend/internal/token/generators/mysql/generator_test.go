/*
©AngelaMos | 2026
generator_test.go

Tests for the connection string and for HTTP requests to a mysql token

Tests:
  The string has canary_ and the token ID as user, and the public address
  The base URL makes no difference
  The user name is added to the metadata, which is replaced if it is no JSON
  Trigger returns ErrHTTPTriggerNotSupported, without an event or an answer

Connects to:
  generator.go - the code under test
*/

package mysql_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/mysql"
)

func newMySQLToken() *token.Token {
	return &token.Token{
		ID:           "abc",
		ManageID:     "manage-abc",
		Type:         token.TypeMySQL,
		Memo:         "unit test mysql",
		AlertChannel: token.ChannelWebhook,
		Enabled:      true,
	}
}

func newGenerator() *mysql.Generator {
	return mysql.New("canary.example.com", 13306)
}

func TestGenerator_TypeIsMySQL(t *testing.T) {
	require.Equal(t, token.TypeMySQL, newGenerator().Type())
}

func TestGenerate_PutsThePublicAddressIntoTheConnectionString(t *testing.T) {
	for host, want := range map[string]string{
		"canary.example.com": "mysql://canary_abc@canary.example.com:13306/" +
			"internal_db",
		"2001:db8::7": "mysql://canary_abc@[2001:db8::7]:13306/internal_db",
	} {
		t.Run(host, func(t *testing.T) {
			art, err := mysql.New(host, 13306).Generate(
				context.Background(), newMySQLToken(), "",
			)
			require.NoError(t, err)
			require.Equal(t, generators.Artifact{
				Kind:             generators.KindConnectionString,
				ConnectionString: want,
			}, art)
		})
	}
}

func TestGenerate_PersistsMySQLUsernameInMetadata(t *testing.T) {
	g := newGenerator()
	tok := newMySQLToken()
	require.Empty(t, tok.Metadata, "fresh token has no metadata yet")

	_, err := g.Generate(context.Background(), tok, "")
	require.NoError(t, err)

	require.NotEmpty(
		t,
		tok.Metadata,
		"Generate must persist mysql_username into token metadata",
	)

	var m map[string]any
	require.NoError(t, json.Unmarshal(tok.Metadata, &m))
	require.Equal(t, "canary_abc", m["mysql_username"])
}

func TestGenerate_PreservesExistingMetadataFields(t *testing.T) {
	g := newGenerator()
	tok := newMySQLToken()
	tok.Metadata = json.RawMessage(`{"existing_field":"keep_me","other":42}`)

	_, err := g.Generate(context.Background(), tok, "")
	require.NoError(t, err)

	var m map[string]any
	require.NoError(t, json.Unmarshal(tok.Metadata, &m))
	require.Equal(t, "keep_me", m["existing_field"])
	other, ok := m["other"].(float64)
	require.True(t, ok)
	require.Equal(t, 42, int(other))
	require.Equal(t, "canary_abc", m["mysql_username"])
}

func TestGenerate_MalformedMetadataIsReplaced(t *testing.T) {
	g := newGenerator()
	tok := newMySQLToken()
	tok.Metadata = json.RawMessage(`{not valid json`)

	_, err := g.Generate(context.Background(), tok, "")
	require.NoError(
		t,
		err,
		"malformed metadata must not block generation — replace with a fresh map",
	)

	var m map[string]any
	require.NoError(t, json.Unmarshal(tok.Metadata, &m))
	require.Equal(t, "canary_abc", m["mysql_username"])
}

func TestGenerate_OverwritesPriorMySQLUsername(t *testing.T) {
	g := newGenerator()
	tok := newMySQLToken()
	tok.Metadata = json.RawMessage(`{"mysql_username":"stale_value"}`)

	_, err := g.Generate(context.Background(), tok, "")
	require.NoError(t, err)

	var m map[string]any
	require.NoError(t, json.Unmarshal(tok.Metadata, &m))
	require.Equal(
		t,
		"canary_abc",
		m["mysql_username"],
		"regeneration must overwrite stale mysql_username with the current token's",
	)
}

func TestGenerate_BaseURLIgnored(t *testing.T) {
	g := newGenerator()

	art1, err := g.Generate(
		context.Background(),
		newMySQLToken(),
		"https://canary.example.com",
	)
	require.NoError(t, err)
	art2, err := g.Generate(
		context.Background(),
		newMySQLToken(),
		"https://different.example.com/sub",
	)
	require.NoError(t, err)
	require.Equal(
		t,
		art1.ConnectionString,
		art2.ConnectionString,
		"baseURL is irrelevant to mysql connection strings",
	)
}

func TestTrigger_ReturnsHTTPNotSupportedError(t *testing.T) {
	g := newGenerator()
	r := httptest.NewRequest(http.MethodGet, "/c/abc", nil)

	evt, resp, err := g.Trigger(
		context.Background(),
		newMySQLToken(),
		r,
	)
	require.Error(t, err)
	require.ErrorIs(t, err, mysql.ErrHTTPTriggerNotSupported)
	require.Nil(t, evt, "no event when HTTP-triggered (mysql uses TCP)")
	require.Nil(t, resp, "no response when HTTP-triggered (mysql uses TCP)")
}
