/*
©AngelaMos | 2026
pixel.go

The 1x1 GIF as a complete answer to a hit

docx, pdf and envfile tokens send it for every hit, and HandleTrigger sends it
for an ID that does not exist. Both have to come from here, because the answer
must not tell whether an ID is real. It forbids caching, or a second visit would
not reach this server.

Connects to:
  handler.go - answers unknown IDs with it, and hits if the generator fails
  generator.go (docx) - answers every hit with it, like those of pdf and envfile
  pixel.go (generators) - has the image
*/

package token

import (
	"net/http"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/pixel"
)

const (
	headerCacheControl = "Cache-Control"
	headerPragma       = "Pragma"

	cacheControlNoStore = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCache       = "no-cache"
)

func PixelResponse() *TriggerResponse {
	return &TriggerResponse{
		StatusCode:  http.StatusOK,
		ContentType: pixel.ContentType,
		Body:        pixel.Clone(),
		ExtraHeaders: map[string]string{
			headerCacheControl: cacheControlNoStore,
			headerPragma:       pragmaNoCache,
		},
	}
}
