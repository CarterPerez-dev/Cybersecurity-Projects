/*
©AngelaMos | 2026
main_test.go

Test that the embedded template.docx is what this command builds

It compares the names and the text of the parts, not the bytes of the archives.

Tests:
  A new build has the same parts as the embedded document

Connects to:
  main.go - the code under test
  template.docx - the document that generator.go (docx) embeds
*/

package main

import (
	"archive/zip"
	"io"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const embeddedTemplate = "../../internal/token/generators/docx/template/template.docx"

func readParts(t *testing.T, path string) map[string]string {
	t.Helper()
	archive, err := zip.OpenReader(path)
	require.NoError(t, err)
	parts := make(map[string]string, len(archive.File))
	for _, f := range archive.File {
		rc, oErr := f.Open()
		require.NoError(t, oErr)
		body, rErr := io.ReadAll(rc)
		require.NoError(t, rErr)
		require.NoError(t, rc.Close())
		parts[f.Name] = string(body)
	}
	require.NoError(t, archive.Close())
	return parts
}

func TestBuildTemplate_MatchesTheEmbeddedTemplate(t *testing.T) {
	built := filepath.Join(t.TempDir(), "template.docx")
	require.NoError(t, buildTemplate(built))
	require.Equal(t, readParts(t, embeddedTemplate), readParts(t, built),
		"run: go run ./cmd/builddocxtemplate "+
			"-out internal/token/generators/docx/template/template.docx")
}
