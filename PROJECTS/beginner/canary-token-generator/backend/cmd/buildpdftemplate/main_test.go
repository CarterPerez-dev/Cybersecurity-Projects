/*
©AngelaMos | 2026
main_test.go

Test that the embedded template.pdf is what this command builds

Tests:
  A new build has the same bytes as the embedded document

Connects to:
  main.go - the code under test
  template.pdf - the document that generator.go (pdf) embeds
*/

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const embeddedTemplate = "../../internal/token/generators/pdf/template/template.pdf"

func TestBuildTemplate_MatchesTheEmbeddedTemplate(t *testing.T) {
	const name = "template.pdf"
	dir := t.TempDir()
	require.NoError(t, buildTemplate(filepath.Join(dir, name)))
	built, err := fs.ReadFile(os.DirFS(dir), name)
	require.NoError(t, err)
	embedded, err := os.ReadFile(embeddedTemplate)
	require.NoError(t, err)

	require.Equal(t, string(built), string(embedded),
		"run: go run ./cmd/buildpdftemplate "+
			"-out internal/token/generators/pdf/template/template.pdf")
}
