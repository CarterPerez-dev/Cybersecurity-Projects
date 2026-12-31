/*
©AngelaMos | 2026
embed.go

Embeds the SQL migrations into the binary
*/

package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
