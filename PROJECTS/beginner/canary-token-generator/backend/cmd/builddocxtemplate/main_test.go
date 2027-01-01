// ©AngelaMos | 2026
// main_test.go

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
