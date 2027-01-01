/*
©AngelaMos | 2026
crypto_test.go

Tests for the encryption of webhook URLs and bot tokens

Tests:
  Only 32 bytes in base64 are a key
  The same text is encrypted differently each time
  Nobody reads it with another key or nonce, or after a change
  The database has neither the URL of a channel nor the token of a bot as it is

Connects to:
  crypto.go, service.go - the code under test
  handler_test.go, telegram_test.go - have the API, the channels and the bots
*/

package notifications_test

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
)

func TestNewEncryptor_TakesOnlyAKeyOf32Bytes(t *testing.T) {
	for length, isKey := range map[int]bool{
		0: false, 16: false, 24: false, 31: false, 32: true, 33: false,
	} {
		_, err := notifications.NewEncryptor(
			base64.StdEncoding.EncodeToString(make([]byte, length)))
		require.Equal(t, isKey, err == nil, length)
	}
	_, err := notifications.NewEncryptor("32 characters, but not in base64")
	require.Error(t, err)
}

func TestEncryptor_OnlyReadsWhatItHasWritten(t *testing.T) {
	secret := []byte(slackURL)
	enc := encryptor(t, 1)
	encrypted, nonce, err := enc.Encrypt(secret)
	require.NoError(t, err)
	again, anotherNonce, err := enc.Encrypt(secret)
	require.NoError(t, err)
	require.NotEqual(t, nonce, anotherNonce)
	require.NotEqual(t, encrypted, again)

	decrypted, err := enc.Decrypt(encrypted, nonce)
	require.NoError(t, err)
	require.Equal(t, secret, decrypted)

	_, err = encryptor(t, 2).Decrypt(encrypted, nonce)
	require.Error(t, err)
	_, err = enc.Decrypt(encrypted, anotherNonce)
	require.Error(t, err)
	encrypted[0]++
	_, err = enc.Decrypt(encrypted, nonce)
	require.Error(t, err)
}

func TestHandler_StoresNoCredentialAsItIs(t *testing.T) {
	a := newAPI(t, newBots())
	require.Equal(t, http.StatusCreated,
		a.create(t, notifications.ChannelTypeSlack, slackURL).Code)
	a.registerBot(t)

	var stored []string
	require.NoError(t, a.db.Select(&stored, `
		SELECT encode(config_enc, 'escape') FROM alert_channels
		 UNION ALL
		SELECT encode(bot_token_enc, 'escape') FROM telegram_webhooks`))
	require.Len(t, stored, 2)
	for _, credential := range stored {
		require.NotContains(t, credential, "SECRET")
	}
}
