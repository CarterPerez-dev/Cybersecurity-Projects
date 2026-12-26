/*
©AngelaMos | 2026
upload.go

Capture of files that clients store on the FTP honeypot

An upload is kept with the hashes that malware databases are searched
by. The event names them, and the content travels next to its data, so
that it reaches the store and never the dashboard. The hash of a file
that was cut short matches no other copy, so such an upload is marked.
*/

package ftpd

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type upload struct {
	content   []byte
	truncated bool
}

func readUpload(data io.Reader) *upload {
	content, err := io.ReadAll(
		io.LimitReader(data, config.DefaultMaxUploadSize+1),
	)
	if len(content) > config.DefaultMaxUploadSize {
		return &upload{
			content:   content[:config.DefaultMaxUploadSize],
			truncated: true,
		}
	}
	return &upload{content: content, truncated: err != nil}
}

func uploadEvent(
	sess *types.Session, filename string, received *upload,
) *types.Event {
	sha256Sum := sha256.Sum256(received.content)
	md5Sum := md5.Sum(received.content)
	file := &types.CapturedFile{
		SessionID: sess.ID,
		SourceIP:  sess.SourceIP,
		Service:   sess.ServiceType,
		Filename:  filename,
		Size:      int64(len(received.content)),
		SHA256:    hex.EncodeToString(sha256Sum[:]),
		MD5:       hex.EncodeToString(md5Sum[:]),
		MimeType:  http.DetectContentType(received.content),
		Content:   received.content,
	}

	ev := event.New(
		sess, types.EventFileUpload, map[string]any{
			"filename":  file.Filename,
			"size":      file.Size,
			"truncated": received.truncated,
			"sha256":    file.SHA256,
			"md5":       file.MD5,
			"mime_type": file.MimeType,
		},
		"file-upload", "mitre:T1105",
	)
	file.Timestamp = ev.Timestamp
	ev.File = file
	return ev
}
