/*
©AngelaMos | 2026
image_test.go

Tests: ImageAnalyzer against image inspect responses

Tests:
  TestImage_RootUser - root with and without a group
  TestImage_UntaggedImage - named by the part of its ID that is its own
  TestImage_PrivilegedPorts - one finding that lists the ports in order
  TestImage_Secrets - variables, build arguments, and overwritten layers
  TestImage_UnreadableHistory - a gap in the scan, unless the image is gone

Connects to:
  image.go - ImageAnalyzer under test
  helpers_test.go - fake daemon shared by the package
*/

package analyzer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/moby/moby/api/types/image"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/docker"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

const inspectedImage = `{
  "Id": "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c4",
  "RepoTags": ["web:1.4"],
  "Config": {"User": %q, "Healthcheck": {"Test": %s}}
}`

func analyzeImage(
	t *testing.T,
	user string,
	healthcheck string,
) finding.Collection {
	t.Helper()
	daemon.Reset()
	return scanImages(t, fmt.Sprintf(inspectedImage, user, healthcheck))
}

func scanImages(t *testing.T, responses ...string) finding.Collection {
	t.Helper()

	for _, response := range responses {
		var img image.InspectResponse
		require.NoError(t, json.Unmarshal([]byte(response), &img))
		daemon.AddImage(img)
	}

	client, err := docker.NewClient()
	require.NoError(t, err)
	findings, err := NewImageAnalyzer(client).Analyze(t.Context())
	require.NoError(t, err)
	return findings
}

func TestImage_RootUser(t *testing.T) {
	const healthcheck = `["CMD", "true"]`

	for _, user := range []string{
		"", "root", "0", "root:root", "0:0", "root:app", "0:1000",
	} {
		findings := analyzeImage(t, user, healthcheck)
		assert.Len(t, byRule(findings, "CIS-4.1"), 1, "user %q", user)
	}
	for _, user := range []string{"app", "1000", "1000:0", "app:root"} {
		findings := analyzeImage(t, user, healthcheck)
		assert.Empty(t, findings, "user %q", user)
	}
}

func TestImage_UntaggedImage(t *testing.T) {
	const (
		first  = "4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c4"
		second = "4bcff0a27ce9d8e1b7a1f1a7ff0a0ee1fb76d5f3f1a1a9b2c7d0e9f8"
	)

	for _, tags := range []string{`null`, `[]`, `["<none>:<none>"]`} {
		daemon.Reset()
		findings := scanImages(
			t,
			`{"Id": "sha256:`+first+`", "RepoTags": `+tags+`, "Config": {}}`,
			`{"Id": "sha256:`+second+`", "RepoTags": `+tags+`, "Config": {}}`,
		)

		names := make(map[string]bool)
		for _, f := range findings {
			names[f.Target.Name] = true
		}
		assert.Equal(
			t,
			map[string]bool{"4bcff63911fc": true, "4bcff0a27ce9": true},
			names,
			tags,
		)
	}
}

func TestImage_PrivilegedPorts(t *testing.T) {
	var img image.InspectResponse
	require.NoError(t, json.Unmarshal([]byte(`{"Config": {
		"User": "app",
		"Healthcheck": {"Test": ["CMD", "true"]},
		"ExposedPorts": {
			"8080/tcp": {}, "443/tcp": {}, "80/tcp": {}, "80/udp": {},
			"22/tcp": {}, "1024/tcp": {}
		}
	}}`), &img))

	for range 100 {
		findings := (&ImageAnalyzer{}).
			analyzeImage(finding.Target{}, img, nil)
		require.Len(t, findings, 1, describe(findings))
		require.Equal(
			t,
			"Image exposes privileged ports: 22, 80, 443",
			findings[0].Title,
		)
		require.Contains(t, findings[0].Description, "--network host")
	}
}

func TestImage_Secrets(t *testing.T) {
	const (
		npmToken  = "npm_aB3xaB3xaB3xaB3xaB3xaB3xaB3xaB3xaB3x"
		awsSecret = "AWS_SECRET_ACCESS_KEY=" +
			"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)

	for name, tc := range map[string]struct {
		env, history, want []string
	}{
		"variable with a telling name": {
			env:  []string{"PATH=/bin", "DB_PASSWORD=hunter2"},
			want: []string{"Sensitive variable in image: DB_PASSWORD"},
		},
		"known token under any name": {
			env:  []string{"GREETING=" + npmToken},
			want: []string{"Potential NPM Access Token detected in image"},
		},
		"known token in a build argument": {
			history: []string{
				"RUN |1 GREETING=" + npmToken + " /bin/sh -c npm ci",
			},
			want: []string{"Potential NPM Access Token detected in image"},
		},
		"build arguments with a telling name": {
			history: []string{
				"RUN |2 GREETING=hello world DB_PASSWORD=hunter2 " +
					"/bin/sh -c make # buildkit",
				"|1 API_KEY=abc123 /bin/sh -c make install",
				"RUN |2 CERTIFICATE=first\nlast SMTP_PASSWORD=hunter2 " +
					"/bin/sh -c make # buildkit",
			},
			want: []string{
				"Sensitive variable in image: DB_PASSWORD",
				"Sensitive variable in image: API_KEY",
				"Sensitive variable in image: SMTP_PASSWORD",
			},
		},
		"build arguments behind one that has assignments in its value": {
			history: []string{
				"RUN |2 JAVA_OPTS=-Xmx1g -Dprofile=prod DB_PASSWORD=hunter2 " +
					"/bin/sh -c mvn package # buildkit",
				"RUN |2 OPTS=-Da=b API_KEY=abc123 " +
					"/bin/bash -o pipefail -c make # buildkit",
				"RUN |2 HELP=run sh -c x SMTP_PASSWORD=hunter2 " +
					"/bin/sh -c make # buildkit",
			},
			want: []string{
				"Sensitive variable in image: DB_PASSWORD",
				"Sensitive variable in image: API_KEY",
				"Sensitive variable in image: SMTP_PASSWORD",
			},
		},
		"address with a password": {
			env: []string{"REDIS_URL=redis://:hunter2@redis:6379"},
			want: []string{
				"Sensitive variable in image: REDIS_URL",
				"Potential Redis Connection String with Password " +
					"detected in image",
			},
		},
		"telling names that only the history has": {
			history: []string{
				"ENV STAGE=1 DB_PASSWORD=hunter2",
				"/bin/sh -c #(nop)  ENV API_KEY=abc123",
				"ARG SIGNING_SECRET=abc123",
			},
			want: []string{
				"Sensitive variable in image: DB_PASSWORD",
				"Sensitive variable in image: API_KEY",
				"Sensitive variable in image: SIGNING_SECRET",
			},
		},
		"the same variable in several places": {
			env: []string{"DB_PASSWORD=hunter2"},
			history: []string{
				"ENV DB_PASSWORD=hunter1",
				"ENV DB_PASSWORD=hunter2",
			},
			want: []string{"Sensitive variable in image: DB_PASSWORD"},
		},
		"variable that a later layer empties": {
			env:     []string{"AWS_SECRET_ACCESS_KEY="},
			history: []string{"ENV " + awsSecret, "ENV AWS_SECRET_ACCESS_KEY="},
			want: []string{
				"Sensitive variable in image: AWS_SECRET_ACCESS_KEY",
				"Potential AWS Secret Access Key detected in image",
			},
		},
		"variable and the layer that set it": {
			env:     []string{awsSecret},
			history: []string{"/bin/sh -c #(nop)  ENV " + awsSecret},
			want: []string{
				"Sensitive variable in image: AWS_SECRET_ACCESS_KEY",
				"Potential AWS Secret Access Key detected in image",
			},
		},
		"nothing secret": {
			env: []string{
				"GPG_KEY=7169605F62C751356D054A26A821E680E5FA6305",
				"GPG_COUCH_KEY=390EF70BB1EA12B2773962950EE62FB37A00258D",
				"PYTHON_SHA256=c4340cacca000fd7366974e87525ead0eb6399bcc0" +
					"e188794ed9b82f4d34cb78",
				"POSTGRES_PASSWORD_FILE=/run/secrets/password",
				"DB_PASSWORD=",
				"REDIS_URL=redis://redis:6379",
				"DATABASE_URL=postgres://db:5432/app",
			},
			history: []string{
				"CMD [\"python3\"]",
				"ENV DATABASE_URL=postgres://db:5432/app",
				"RUN /bin/sh -c apt-get install -y passwd # buildkit",
				"RUN |1 VERSION=3.12 /bin/sh -c echo $VERSION",
				"RUN |1 VERSION=3.12 /bin/sh -c DB_PASSWORD=$(cat /pw) make",
				"RUN |1 VERSION=3.12 env DB_PASSWORD=$PW make # buildkit",
				"RUN /bin/sh -c PASSWORD=$1 make # buildkit",
				"RUN |2 DB_PASSWORD= API_KEY_FILE=/run/key /bin/sh -c make",
				"ENV PASSWORD_MIN_LENGTH=12",
				"ARG DB_PASSWORD",
				"COPY PASSWORD=x / # buildkit",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			response, err := json.Marshal(map[string]any{
				"Id": "sha256:web",
				"Config": map[string]any{
					"User":        "app",
					"Env":         tc.env,
					"Healthcheck": map[string]any{"Test": []string{"CMD"}},
				},
			})
			require.NoError(t, err)

			daemon.Reset()
			daemon.AddHistory("sha256:web", tc.history...)
			findings := scanImages(t, string(response))

			var titles []string
			for _, f := range findings {
				titles = append(titles, f.Title)
				assert.Equal(t, "CIS-4.10", f.RuleID)
				assert.Equal(t, finding.SeverityHigh, f.Severity)
			}
			assert.Equal(t, tc.want, titles)
		})
	}
}

func TestImage_UnreadableHistory(t *testing.T) {
	for status, isFailure := range map[int]bool{
		http.StatusInternalServerError: true,
		http.StatusNotFound:            false,
	} {
		var img image.InspectResponse
		require.NoError(t, json.Unmarshal(
			[]byte(`{"Id": "sha256:web", "Config": {"User": "root"}}`),
			&img,
		))
		daemon.Reset()
		daemon.AddImage(img)
		daemon.FailHistory("sha256:web", status)

		client, err := docker.NewClient()
		require.NoError(t, err)
		findings, err := NewImageAnalyzer(client).Analyze(t.Context())
		assert.Equal(t, isFailure, err != nil, "status %d", status)
		assert.Len(t, byRule(findings, "CIS-4.1"), 1, describe(findings))
	}
}
