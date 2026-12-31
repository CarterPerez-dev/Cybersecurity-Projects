/*
©AngelaMos | 2026
dockerfile_test.go

Tests: DockerfileAnalyzer against the forms BuildKit accepts

Covers what a line-by-line reading gets wrong: several variables in one
instruction, stages that build on other stages, base images named
through build arguments, and scripts and files written as heredocs. The
list below is a selection.

Tests:
  TestDockerfile_UserFromVariable - the user a plain docker build sets
  TestDockerfile_RootUserDuringBuild - only the user of the final image
breaks the CIS control
  TestDockerfile_EveryVariableIsChecked - all pairs of ENV and ARG, and an
ARG that leaves its value to the build command
  TestDockerfile_RoutineStepsAreNotSecrets - checksums, user creation, and
variables that hold a switch, a file name, an address, or nothing
  TestDockerfile_UnsetVariablesAreNotSecrets - ENV --unset lists names
  TestDockerfile_AddSources - each source of an ADD is judged by what COPY
could do with it
  TestDockerfile_AddGitSources - which addresses BuildKit clones, and which
of those name a complete commit
  TestDockerfile_AddChecksumFromVariable - an empty checksum verifies
nothing, and one that the build requires cannot be empty
  TestDockerfile_SecretRemediation - the same advice however a secret was
found, never one that puts it into the image history
  TestDockerfile_StagePerPlatform - every platform has to pass
  TestDockerfile_DownloadsRunByAShell - in every script a RUN can hold, but
not in a text, a comment, or a file that is only written
  TestDockerfile_Sudo - in every script a RUN can hold, but not as a package
or in a file that is only written
  TestDockerfile_Locations - a finding points at its instruction, and one
about a missing USER at the final stage

Connects to:
  dockerfile.go - DockerfileAnalyzer under test
  helpers_test.go - inline Dockerfiles and finding lookups
*/

package analyzer

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/benchmark"
)

const randomToken = "aZ3kQ9xLmP7vRt2YwNc8BdF5gHjK4sUe"

func buildSteps(steps string) string {
	return "FROM alpine:3.20\n" + steps +
		"\nUSER app\nHEALTHCHECK CMD true\n"
}

func TestDockerfile_RootUser(t *testing.T) {
	as := func(user string) string {
		return "FROM alpine:3.20\nUSER " + user + "\nHEALTHCHECK CMD true\n"
	}

	for _, user := range []string{
		"root", "0", "root:root", "0:0", "root:app", "0:1000", "00",
	} {
		findings := analyzeDockerfile(t, as(user))
		if assert.Len(t, findings, 1, user) {
			assert.Equal(t, "CIS-4.1", findings[0].RuleID, user)
			assert.Equal(t, 2, findings[0].Location.Line, user)
		}
	}
	for _, user := range []string{
		"app", "1000", "1000:0", "app:root", "rootless:app",
	} {
		assert.Empty(t, analyzeDockerfile(t, as(user)), user)
	}
}

func TestDockerfile_UserFromVariable(t *testing.T) {
	const rest = "\nHEALTHCHECK CMD true\n"

	for _, file := range []string{
		"FROM alpine:3.20\nARG APP_USER=root\nUSER ${APP_USER}",
		"FROM alpine:3.20\nENV APP_USER=root\nUSER $APP_USER",
		"FROM alpine:3.20\nARG UID=0 GID=1000\nUSER ${UID}:${GID}",
		"FROM alpine:3.20\nUSER ${APP_USER:-root}",
		"FROM alpine:3.20\nENV 0=app\nUSER ${APP_USER:-root}",
		"FROM alpine:3.20\nUSER root:${APP_GROUP}",
		"FROM alpine:3.20\nARG PREFIX\nUSER ${PREFIX}root",
		"FROM alpine:3.20\nARG APP_USER\nUSER ${APP_USER}",
		"FROM alpine:3.20\nARG APP_USER\nUSER ${APP_USER?is not set}",
		"ARG APP_USER=app\nFROM alpine:3.20\nUSER ${APP_USER}",
		"FROM alpine:3.20 AS base\nENV APP_USER=root\n" +
			"FROM base\nUSER ${APP_USER}",
	} {
		findings := analyzeDockerfile(t, file+rest)
		if assert.Len(t, findings, 1, "%s\n%s", file, describe(findings)) {
			assert.Equal(t, "CIS-4.1", findings[0].RuleID, file)
		}
	}

	for _, file := range []string{
		"FROM alpine:3.20\nARG APP_USER=app\nUSER ${APP_USER}",
		"FROM alpine:3.20\nARG APP_USER\nUSER ${APP_USER:-app}",
		"FROM alpine:3.20\nENV 0=root\nUSER ${APP_USER:-app}",
		"FROM alpine:3.20\nENV 0=app\nUSER $0",
		"FROM alpine:3.20\nARG APP_USER\nUSER ${APP_USER:?is not set}",
		"FROM alpine:3.20\nARG APP_USER\nENV RUN_AS=${APP_USER:?}\n" +
			"USER ${RUN_AS}",
		"FROM jupyter/base-notebook:x86_64-python-3.11.6\nUSER ${NB_UID}",
		"FROM jupyter/base-notebook:x86_64-python-3.11.6\nUSER ${NB_UID?}",
		"FROM alpine:3.20\nUSER ${PREFIX}root",
		"FROM alpine:3.20\nUSER root${SUFFIX}",
		"FROM alpine:3.20\nENV RUN_AS=${APP_USER}\nUSER ${RUN_AS}",
	} {
		findings := analyzeDockerfile(t, file+rest)
		assert.Empty(t, findings, "%s\n%s", file, describe(findings))
	}
}

func TestDockerfile_RootUserDuringBuild(t *testing.T) {
	const app = "USER app\nHEALTHCHECK CMD true\n"

	for file, want := range map[string][]string{
		"FROM alpine:3.20\nUSER root\n" + app: {"DS-USER-ROOT"},
		"FROM alpine:3.20 AS build\nUSER root\nFROM alpine:3.20\n" + app: {
			"DS-USER-ROOT",
		},
		"FROM alpine:3.20 AS base\nUSER root\nFROM base\n" + app: {
			"DS-USER-ROOT",
		},
		"FROM alpine:3.20 AS base\n" + app + "USER root\nFROM base\n": {
			"CIS-4.1",
		},
		"FROM alpine:3.20 AS build\nUSER root\nFROM alpine:3.20\n" +
			"HEALTHCHECK CMD true\n": {"DS-USER-ROOT", "CIS-4.1"},
	} {
		var ruleIDs []string
		for _, f := range analyzeDockerfile(t, file) {
			ruleIDs = append(ruleIDs, f.RuleID)
		}
		assert.Equal(t, want, ruleIDs, file)
	}
}

func TestDockerfile_EveryVariableIsChecked(t *testing.T) {
	for _, step := range []string{
		"ENV DB_PASSWORD=hunter2",
		"ENV DB_PASSWORD hunter2",
		"ENV NODE_ENV=production DB_PASSWORD=hunter2 PORT=8080",
		"ENV NODE_ENV=production \\\n    PORT=8080 \\\n    DB_PASSWORD=hunter2",
		"ENV DB_PASSWORD=$DB_PASSWORD",
		"ARG DB_PASSWORD",
		"ARG DB_PASSWORD=",
		"ARG VERSION=1 DB_PASSWORD=hunter2",
		"ARG VERSION DB_PASSWORD",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		if assert.Len(t, findings, 1, "%s\n%s", step, describe(findings)) {
			assert.Equal(t, "CIS-4.10", findings[0].RuleID)
			assert.Contains(t, findings[0].Title, "DB_PASSWORD")
		}
	}
}

func TestDockerfile_RoutineStepsAreNotSecrets(t *testing.T) {
	const checksum = "0e9a10afa0d2d77607bcc418182cf670f7d10395b604a6b70b2f6" +
		"bd778a809f835b68bdbab62573373834cad8f3d71b2c2b054a5009889748a73b" +
		"8285c577ecc"

	for _, step := range []string{
		`RUN echo "` + checksum + `  app.tgz" | sha512sum -c -`,
		"RUN adduser --disabled-password --no-create-home app",
		"RUN apt-get install -y passwd ca-certificates",
		"LABEL build.id=123e4567-e89b-12d3-a456-426614174000",
		"ENV POSTGRES_PASSWORD_FILE=/run/secrets/db_password",
		"ENV GOOGLE_APPLICATION_CREDENTIALS=/run/secrets/gcp",
		"ENV ALLOW_EMPTY_PASSWORD=yes",
		"ENV TOKENIZERS_PARALLELISM=false KEYCLOAK_URL=http://sso:8080",
		"ENV REDIS_URL=redis://redis:6379 DATABASE_URL=sqlite:////data/a.db",
		`ENV DB_PASSWORD= API_KEY=""`,
		"ARG DATABASE_URL=postgres://db:5432/app",
		"ARG RECAPTCHA_SITE_KEY",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		assert.Empty(t, findings, "%s\n%s", step, describe(findings))
	}
}

func TestDockerfile_AddSources(t *testing.T) {
	const (
		file   = "CIS-4.9"
		remote = "DS-ADD-URL"
		sum    = "sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2" +
			"945d1036d1dc68d"
	)

	for step, want := range map[string][]string{
		"ADD rootfs.tar /":                              nil,
		"ADD rootfs.tar.gz /":                           nil,
		"ADD rootfs.tgz /":                              nil,
		"ADD rootfs.tar.bz2 /":                          nil,
		"ADD rootfs.tbz2 /":                             nil,
		"ADD rootfs.tar.xz /":                           nil,
		"ADD rootfs.txz /":                              nil,
		"ADD rootfs.tar.zst /":                          nil,
		"ADD one.tar.gz two.tar.xz /":                   nil,
		`ADD ["root fs.tar.xz", "/"]`:                   nil,
		`ADD "rootfs.tar.xz" /`:                         nil,
		`ADD "https://e.com/x" /`:                       {remote},
		"ADD app.js /app/":                              {file},
		"ADD app.js app.tar.gz /app/":                   {file},
		"ADD app.tar.gz config.json /app/":              {file},
		"ADD app.js /app.tar.gz":                        {file},
		"ADD https://example.com/app.tar.gz /":          {remote},
		"ADD app.tar.gz https://example.com/x /app/":    {remote},
		"ADD config.json https://example.com/x /app/":   {file, remote},
		"ADD git@github.com:moby/buildkit.git /src":     {remote},
		"ADD git@example.com/app.txt /src":              {file},
		"ADD icon@2x.png /src":                          {file},
		"ADD --chown=1:1 https://example.com/x /":       {remote},
		"ADD --checksum=" + sum + " https://e.com/x /":  nil,
		"ADD --checksum= https://e.com/x /":             {remote},
		`ADD --checksum="" https://e.com/x /`:           {remote},
		"ADD --checksum=$SUM https://e.com/x.tar.gz /x": {remote},
		"ADD --unpack rootfs.tar.gz /":                  nil,
		"ADD --unpack=true rootfs.tar.gz /":             nil,
		"ADD --unpack=false rootfs.tar.gz /":            {file},
		"ADD --unpack=False rootfs.tar.gz /":            {file},
		"ADD --unpack=true https://e.com/x.tar.gz /x":   {remote},
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		var ruleIDs []string
		for _, f := range findings {
			ruleIDs = append(ruleIDs, f.RuleID)
		}
		assert.Equal(t, want, ruleIDs, step)
	}
}

func TestDockerfile_AddGitSources(t *testing.T) {
	const (
		commit       = "bb41e835b6c3523c7c45b248cf4b45e7f862bc42"
		sha256Commit = "24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b" +
			"2945d1036d1dc68d"
	)

	for _, source := range []string{
		"https://example.com/app.git?commit=" + commit,
		"https://example.com/app.git?commit=" + sha256Commit,
		"https://example.com/app.git?tag=v1&checksum=" + commit,
		"'https://example.com/app.git?tag=v1&checksum=" + commit + "'",
		"https://example.com/app.git?ref=" + commit,
		"https://example.com/app.git#" + commit,
		"https://example.com/app.git#" + sha256Commit,
		"https://example.com/app.git#" + commit + ":docs",
		"https://example.com/app.git?subdir=docs#" + commit,
		"https://example.com/app.git?checksum=bb41e83#" + commit,
		"ssh://git@example.com/app?commit=" + commit,
		"git://example.com/app#" + commit,
		"git@example.com:app#" + commit,
		"gitlab@gitlab.example.com:team/app.git#" + commit,
		"ci_user-1@example.com:app?commit=" + commit,
		"HTTPS://example.com/app.git#" + commit,
		"--checksum=" + commit + " https://example.com/app.git?tag=v1",
		"--checksum=" + commit + " git@example.com:app.git",
		"--checksum=bb41e83 https://example.com/app.git#" + commit,
	} {
		findings := analyzeDockerfile(t, buildSteps("ADD "+source+" /src"))
		assert.Empty(t, findings, source)
	}

	for _, source := range []string{
		"https://example.com/app.git",
		"https://example.com/app.git?tag=v1",
		"https://example.com/app.git?tag=" + commit,
		"https://example.com/app.git?ref=v1",
		"https://example.com/app.git?ref=bb41e83",
		"https://example.com/app.git?commit=b",
		"https://example.com/app.git?commit=" + commit[1:],
		"https://example.com/app.git?tag=v1&checksum=bb41e83",
		"https://example.com/app.git?commit=b&checksum=" + commit,
		"https://example.com/app.git?checksum=b&commit=" + commit,
		"https://example.com/app.git?checksum=b&commit=" + commit[1:],
		"https://example.com/app.git#v1",
		"https://example.com/app.git#bb41e83",
		"https://example.com/app.git#" + commit + "-x",
		"https://example.com/app.git#v1:" + commit,
		"https://example.com/app.git/#" + commit,
		"https://example.com/app.tar?checksum=" + commit,
		"https://example.com/get?repo=app.git#" + commit,
		"https://example.com/get?repo=app.git?commit=" + commit,
		"https://example.git#" + commit,
		"git@example.com:app.git",
		"deploy@example.com:app.git",
		"gitlab@gitlab.example.com:team/app.git#v1",
		"--checksum= https://example.com/app.git?tag=v1",
		"--checksum=bb41e83 https://example.com/app.git?tag=v1",
		"--checksum=bb41e83 git@example.com:app.git",
	} {
		findings := analyzeDockerfile(t, buildSteps("ADD "+source+" /src"))
		if assert.Len(t, findings, 1, source) {
			assert.Equal(t, "DS-ADD-URL", findings[0].RuleID, source)
		}
	}
}

func TestDockerfile_AddFromVariable(t *testing.T) {
	const (
		file   = "CIS-4.9"
		remote = "DS-ADD-URL"
		commit = "bb41e835b6c3523c7c45b248cf4b45e7f862bc42"
		add    = "ADD https://example.com/app.git#${COMMIT} /src"
	)
	longPath := strings.Repeat("a", 1000)

	for steps, want := range map[string][]string{
		"ARG COMMIT=" + commit + "\n" + add: nil,
		"ENV COMMIT=" + commit + "\n" + add: nil,
		"ARG COMMIT=v1.2.0\n" + add:         {remote},
		"ARG COMMIT\n" + add:                {remote},
		add:                                 {remote},
		`ADD "https://example.com/` + longPath + `" /`: {remote},
		"ARG FILE=https://example.com/x\nADD $FILE /":  {remote},
		"ARG VERSION\nARG FILE=https://example.com/${VERSION:?}.tar.gz\n" +
			"ADD $FILE /": {remote},
		"ARG FILE=rootfs.tar.xz\nADD \"$FILE\" /": nil,
		"ADD ${FILE:-rootfs.tar.xz} /":            nil,
		"ARG FILE=app.js\nADD ${FILE} /":          {file},
		"ADD ${FILE} /":                           {file},
	} {
		findings := analyzeDockerfile(t, buildSteps(steps))
		var ruleIDs []string
		for _, f := range findings {
			ruleIDs = append(ruleIDs, f.RuleID)
		}
		assert.Equal(t, want, ruleIDs, steps)
	}
}

func TestDockerfile_AddChecksumFromVariable(t *testing.T) {
	const (
		commit = "bb41e835b6c3523c7c45b248cf4b45e7f862bc42"
		sum    = "sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2" +
			"945d1036d1dc68d"
		file       = " https://example.com/x.tar.gz /x.tar.gz"
		repository = " https://example.com/app.git?tag=v1 /src"
	)

	for _, steps := range []string{
		"ARG SUM=" + sum + "\nADD --checksum=$SUM" + file,
		"ENV SUM=" + sum + "\nADD --checksum=\"${SUM}\"" + file,
		"ADD --checksum=${SUM:-" + sum + "}" + file,
		"ARG SUM\nADD --checksum=${SUM:?}" + file,
		"ARG SUM\nADD --checksum=sha256:${SUM?}" + file,
		"ARG SUM\nENV CHECKSUM=${SUM:?}\nADD --checksum=$CHECKSUM" + file,
		"ARG SUM=" + commit + "\nADD --checksum=$SUM" + repository,
		"ARG SUM\nADD --checksum=\"${SUM:?is not set}\"" + repository,
		"ARG SUM\nADD https://example.com/app.git?checksum=${SUM:?} /src",
	} {
		findings := analyzeDockerfile(t, buildSteps(steps))
		assert.Empty(t, findings, "%s\n%s", steps, describe(findings))
	}

	for _, steps := range []string{
		"ARG SUM\nADD --checksum=$SUM" + file,
		"ARG SUM\nADD --checksum=${SUM?}" + file,
		"ARG SUM\nADD --checksum=\"${SUM?is not set}\"" + file,
		"ARG SUM=\nADD --checksum=${SUM?}" + file,
		"ARG SUM\nADD --checksum=${SUM:+" + sum + "}" + file,
		"ARG SUM VERIFY\nADD --checksum=${VERIFY:+${SUM:?}}" + file,
		"ARG SUM=" + sum + "\nFROM alpine:3.20\nADD --checksum=$SUM" + file,
		"ARG SUM\nADD --checksum=$SUM" + repository,
		"ARG SUM\nADD --checksum=${SUM?}" + repository,
		"ARG SUM\nADD --checksum=${SUM?${A:-${B:-missing}}}" + repository,
		"ARG SUM=bb41e83\nADD --checksum=$SUM" + repository,
		"ARG SUM=bb41e83\nADD --checksum=${SUM:?}" + repository,
		"ARG SUM\nADD https://example.com/app.git#${SUM:?} /src",
		"ARG SUM\nADD https://example.com/app.git" +
			"?commit=b&checksum=${SUM:?} /src",
	} {
		findings := analyzeDockerfile(t, buildSteps(steps))
		if assert.Len(t, findings, 1, "%s\n%s", steps, describe(findings)) {
			assert.Equal(t, "DS-ADD-URL", findings[0].RuleID, steps)
			assert.Contains(t, findings[0].Remediation, "write ${SUM:?}")
		}
	}
}

func TestDockerfile_UnsetVariablesAreNotSecrets(t *testing.T) {
	for _, step := range []string{
		"ENV --unset DB_PASSWORD",
		"ENV --unset NODE_ENV DB_PASSWORD API_KEY",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		assert.Empty(t, findings, "%s\n%s", step, describe(findings))
	}
}

func TestDockerfile_RandomValues(t *testing.T) {
	for _, step := range []string{
		"ARG BLOB=" + randomToken,
		"ENV BLOB=" + randomToken,
		"ENV BLOB " + randomToken,
		`ENV BLOB="` + randomToken + `"`,
		"ENV NODE_ENV=production BLOB=" + randomToken,
		"ENV BLOB=" + randomToken[:16],
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		if assert.Len(t, findings, 1, "%s\n%s", step, describe(findings)) {
			assert.Equal(t, "DS-HIGH-ENTROPY", findings[0].RuleID)
			assert.Contains(t, findings[0].Title, "BLOB")
		}
	}
}

func TestDockerfile_OrdinaryValuesAreNotRandom(t *testing.T) {
	for _, step := range []string{
		`ENV PATH="/opt/venv/bin:/usr/local/cargo/bin:/home/app/.bun/bin:$PATH"`,
		`ENV JAVA_OPTS="-XX:MaxRAMPercentage=75 -Dfile.encoding=UTF-8 -Xlog:gc"`,
		"ENV DOWNLOADS=https://dl.example.com/Tools/v1.27/linux-amd64.tar.gz",
		"ENV PYTHONPATH=/usr/local/lib/python3.12/site-packages",
		"ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64/jre",
		`ENV GREETING="The quick brown fox jumps over 13 lazy dogs"`,
		"ENV BASE_SYSTEM=Ubuntu-24.04-LTS",
		"ENV MODEL=meta-llama/Llama-3.1-70B-Instruct",
		"ENV PYTHON_SHA256=c4340cacca000fd7366974e87525ead0eb6399bcc0e188" +
			"794ed9b82f4d34cb78",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		assert.Empty(t, findings, "%s\n%s", step, describe(findings))
	}
}

func TestDockerfile_SecretRemediation(t *testing.T) {
	control, _ := benchmark.Get("4.10")

	for _, step := range []string{
		"ENV DB_PASSWORD=hunter2",
		"ENV BLOB=" + randomToken,
		"LABEL key=AKIAIOSFODNN7EXAMPLE",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		if assert.Len(t, findings, 1, "%s\n%s", step, describe(findings)) {
			assert.Equal(
				t,
				control.Remediation,
				findings[0].Remediation,
				step,
			)
		}
	}
}

func TestDockerfile_UnpinnedBaseImages(t *testing.T) {
	const rest = "\nUSER app\nHEALTHCHECK CMD true\n"

	for _, from := range []string{
		"FROM nginx",
		"FROM nginx:latest",
		"FROM registry.local:5000/app",
		"FROM --platform=linux/amd64 nginx",
		"ARG BASE=node:latest\nFROM ${BASE}",
		"ARG TAG=latest\nARG BASE=node:${TAG}\nFROM $BASE",
		"ARG BASE\nFROM ${BASE:-node}",
		"FROM alpine:3.20 AS deps\nFROM nginx",
	} {
		findings := analyzeDockerfile(t, from+rest)
		if assert.Len(t, findings, 1, "%s\n%s", from, describe(findings)) {
			assert.Equal(t, "DS-LATEST-TAG", findings[0].RuleID)
		}
	}
}

func TestDockerfile_PinnedBaseImages(t *testing.T) {
	const (
		rest   = "\nUSER app\nHEALTHCHECK CMD true\n"
		digest = "sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4" +
			"f27761f8e1ad6b"
	)

	for _, from := range []string{
		"FROM scratch",
		"FROM node:20.11.1-alpine AS deps\nFROM deps",
		"FROM node:20.11.1-alpine AS Deps\nFROM deps AS build\nFROM build",
		"FROM registry.local:5000/app:1.4",
		"FROM alpine@" + digest,
		"FROM alpine:latest@" + digest,
		"ARG BASE=node:20.11.1-alpine\nFROM ${BASE}",
		`ARG BASE="node:20.11.1-alpine"` + "\nFROM ${BASE}",
		"ARG BASE\nFROM ${BASE}",
		"ARG TAG\nFROM node:${TAG}",
	} {
		findings := analyzeDockerfile(t, from+rest)
		assert.Empty(t, findings, "%s\n%s", from, describe(findings))
	}

	own, err := NewDockerfileAnalyzer("../../Dockerfile").
		Analyze(t.Context())
	require.NoError(t, err)
	assert.Empty(t, byRule(own, "DS-LATEST-TAG"), describe(own))
}

func TestDockerfile_InheritedInstructions(t *testing.T) {
	const base = "FROM node:20.11.1-alpine AS base\nUSER node\n" +
		"HEALTHCHECK CMD true\n"

	testCases := []struct {
		name  string
		final string
		want  []string
	}{
		{"stage built on base", "FROM base", nil},
		{"through another stage", "FROM base AS build\nFROM build", nil},
		{
			"unrelated stage",
			"FROM node:20.11.1-alpine",
			[]string{"CIS-4.1", "CIS-4.6"},
		},
		{
			"copying from base",
			"FROM node:20.11.1-alpine\nCOPY --from=base /app /app",
			[]string{"CIS-4.1", "CIS-4.6"},
		},
		{"base with its user reset", "FROM --reset=user base", []string{
			"CIS-4.1",
		}},
		{"base reset completely", "FROM --reset=all base", []string{
			"CIS-4.1", "CIS-4.6",
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			findings := analyzeDockerfile(t, base+tc.final+"\n")
			var ruleIDs []string
			for _, f := range findings {
				ruleIDs = append(ruleIDs, f.RuleID)
			}
			assert.Equal(t, tc.want, ruleIDs, describe(findings))
		})
	}
}

func TestDockerfile_StagePerPlatform(t *testing.T) {
	const (
		from   = "FROM alpine:3.20 AS base-"
		app    = "\nUSER app\nHEALTHCHECK CMD true\n"
		root   = "\nUSER root\nHEALTHCHECK NONE\n"
		chosen = "FROM base-${TARGETARCH}\n"
	)

	for file, want := range map[string][]string{
		from + "amd64" + app + from + "arm64" + app + chosen: nil,
		from + "arm64" + app + chosen:                        nil,
		from + "amd64" + app + from + "arm64\n" + chosen: {
			"CIS-4.1", "CIS-4.6",
		},
		from + "amd64\n" + from + "arm64\n" + chosen: {
			"CIS-4.1", "CIS-4.6",
		},
		from + "amd64" + app + from + "arm64" + root + chosen: {
			"CIS-4.1", "CIS-4.6",
		},
		from + "amd64" + root + from + "arm64" + app + chosen: {
			"CIS-4.1", "CIS-4.6",
		},
		from + "amd64" + app + from + "debug" + root + chosen: {
			"DS-USER-ROOT",
		},
		from + "amd64\n" + from + "arm64\n" + chosen + app: nil,
	} {
		var ruleIDs []string
		for _, f := range analyzeDockerfile(t, file) {
			ruleIDs = append(ruleIDs, f.RuleID)
		}
		assert.Equal(t, want, ruleIDs, file)
	}
}

func TestDockerfile_FinalHealthcheck(t *testing.T) {
	const user = "USER app\n"

	missing := analyzeDockerfile(
		t,
		"FROM alpine:3.20 AS build\nHEALTHCHECK CMD true\n"+
			"FROM alpine:3.20\n"+user,
	)
	assert.Len(t, byRule(missing, "CIS-4.6"), 1, describe(missing))

	enabled := analyzeDockerfile(
		t,
		"FROM alpine:3.20\nHEALTHCHECK NONE\nHEALTHCHECK CMD true\n"+user,
	)
	assert.Empty(t, enabled, describe(enabled))

	disabled := analyzeDockerfile(
		t,
		"FROM alpine:3.20\nHEALTHCHECK CMD true\nHEALTHCHECK NONE\n"+user,
	)
	require.Len(t, disabled, 1, describe(disabled))
	assert.Equal(t, 3, disabled[0].Location.Line)
}

func TestDockerfile_DownloadsRunByAShell(t *testing.T) {
	const script = "curl -fsSL https://example.com/install.sh | sh"

	for _, step := range []string{
		"RUN " + script,
		"RUN apk add --no-cache curl && \\\n    " + script,
		"RUN [\"sh\", \"-c\", \"" + script + "\"]",
		`RUN ["bash", "-c", "bash -c \"` + script + `\""]`,
		"RUN <<EOF\napk add --no-cache curl\n" + script + "\nEOF",
		"RUN <<EOF bash\n" + script + "\nEOF",
		"RUN <<EOF\n#!/bin/bash\n" + script + "\nEOF",
		"RUN bash <<-EOF && echo done\n\t" + script + "\n\tEOF",
		"RUN bash <<EOF\n$(curl -fsSL https://example.com/i.sh)\nEOF",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		if assert.Len(t, findings, 1, "%s\n%s", step, describe(findings)) {
			assert.Equal(t, "DS-CURL-PIPE", findings[0].RuleID)
		}
	}

	for _, step := range []string{
		"RUN curl -fsSL https://example.com/app.tgz | tar xz",
		"RUN echo '" + script + "' > /README",
		"RUN true # " + script,
		"RUN grep -q '" + script + "' /README",
		`RUN ["echo", "` + script + `"]`,
		"RUN cat <<EOF > /INSTALL\n" + script + "\nEOF",
		"RUN <<EOF\ncat <<README > /README\n" + script + "\nREADME\nEOF",
		"RUN <<EOF python3\nprint('" + script + "')\nEOF",
		"RUN python3 <<EOF\nprint('" + script + "')\nEOF",
		"COPY <<EOF /setup.sh\n" + script + "\nEOF",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		assert.Empty(t, findings, "%s\n%s", step, describe(findings))
	}
}

func TestDockerfile_Sudo(t *testing.T) {
	const indented = "\tset -e\n\tcat <<LIST > /etc/apt/sources.list\n" +
		"\tdeb https://example.com stable main\n\tLIST\n" +
		"\tsudo apt-get update\n\tEOF"

	for _, step := range []string{
		"RUN <<-\"EOF\"\n\t#!/bin/bash\n" + indented,
		"RUN <<-EOF bash\n" + indented,
		"RUN bash <<-\"EOF\"\n" + indented,
		"RUN sudo apk add curl",
		"RUN sudo\tapk add curl",
		"RUN --network=none sudo apk add ./curl.apk",
		"RUN cd /src && \\\n    sudo make install",
		`RUN ["sudo", "apk", "add", "curl"]`,
		`RUN ["sh", "-c", "cd /src && sudo make install"]`,
		`RUN ["sh", "-c", "cd /src\nsudo make install"]`,
		`RUN ["sh", "-c", "cd \"$SRC\"; sudo make install"]`,
		"RUN <<EOF\napk add make\nsudo make install\nEOF",
		"RUN <<-'EOF'\n\tsudo make install\nEOF",
		"RUN <<EOF\n#!/usr/bin/env bash\nsudo make install\nEOF",
		"RUN <<EOT bash\n  set -ex\n  sudo apt-get update\nEOT",
		"RUN /bin/bash -e <<EOF\nsudo make install\nEOF",
		"RUN bash -euxo pipefail <<EOF\nsudo make install\nEOF",
		"RUN /usr/bin/env bash <<EOF\nsudo make install\nEOF",
		"RUN bash <<EOF && echo done\nsudo make install\nEOF",
		"RUN set -e; bash <<EOF\nsudo make install\nEOF",
		"RUN cat <<EOF | bash\nsudo make install\nEOF",
		"RUN su app <<EOF\nsudo make install\nEOF",
		"RUN cat <<ONE > /log && bash <<TWO\nmade\nONE\nsudo make\nTWO",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		if assert.Len(t, findings, 1, "%s\n%s", step, describe(findings)) {
			assert.Equal(t, "DS-SUDO", findings[0].RuleID, step)
		}
	}

	for _, step := range []string{
		"RUN apt-get install -y sudo curl",
		"RUN apt-get install -y \\\n    sudo \\\n    curl",
		"RUN usermod -aG sudo app",
		`RUN ["apt-get", "install", "sudo", "curl"]`,
		`RUN ["echo", "first; sudo make"]`,
		`RUN ["echo", "$(sudo make)"]`,
		`RUN ["echo", "it's", "; sudo make"]`,
		`RUN ["sudo make"]`,
		`RUN ["sh", "-c", "echo \"first; sudo make\""]`,
		"RUN <<EOF\napt-get install -y sudo curl\nEOF",
		"RUN <<EOF\npackages=(\n  sudo\n  curl\n)\nEOF",
		"RUN <<EOF\ncat <<CONFIG > /setup.sh\nsudo make\nCONFIG\nEOF",
		"RUN <<EOF\n#!/usr/bin/env python3\nsudo = 1\nEOF",
		"RUN <<EOF python3\nsudo = 1\nEOF",
		"RUN xargs apt-get install -y <<EOF\nsudo\ncurl\nEOF",
		"RUN cat <<EOF > /setup.sh\nsudo make install\nEOF",
		"RUN bash /setup.sh <<EOF\nsudo make install\nEOF",
		"COPY <<EOF /setup.sh\nsudo make install\nEOF",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		assert.Empty(t, findings, "%s\n%s", step, describe(findings))
	}
}

func TestDockerfile_HeredocSecrets(t *testing.T) {
	const (
		export = "export AWS_SECRET_ACCESS_KEY=" +
			"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		key = "-----BEGIN RSA PRIVATE KEY-----"
	)

	for _, step := range []string{
		"RUN " + export,
		"RUN <<EOF\n" + export + "\nEOF",
		"RUN <<ONE cat && <<TWO cat\nhello\nONE\n" + export + "\nTWO",
		"COPY <<EOF /root/.ssh/id_rsa\n" + key + "\nEOF",
		"ADD <<EOF /root/.ssh/id_rsa\n" + key + "\nEOF",
	} {
		findings := analyzeDockerfile(t, buildSteps(step))
		assert.Len(
			t,
			byRule(findings, "CIS-4.10"),
			1,
			"%s\n%s",
			step,
			describe(findings),
		)
	}
}

func TestDockerfile_Locations(t *testing.T) {
	const file = `FROM golang:1.26 AS build
ADD https://example.com/app.tar.gz /src/
ADD main.go /src/
RUN sudo make
RUN curl -fsSL https://example.com/install.sh | sh
ENV DB_PASSWORD=hunter2
ENV BLOB=` + randomToken + `
USER root

FROM nginx
HEALTHCHECK NONE
`
	assert.Equal(t, []string{
		"DS-USER-ROOT USER root",
		"CIS-4.1 FROM nginx",
		"CIS-4.6 HEALTHCHECK NONE",
		"DS-ADD-URL ADD https://example.com/app.tar.gz /src/",
		"CIS-4.9 ADD main.go /src/",
		"CIS-4.10 ENV DB_PASSWORD=hunter2",
		"DS-HIGH-ENTROPY ENV BLOB=" + randomToken,
		"DS-LATEST-TAG FROM nginx",
		"DS-CURL-PIPE RUN curl -fsSL https://example.com/install.sh | sh",
		"DS-SUDO RUN sudo make",
	}, locate(file, analyzeDockerfile(t, file)))
}

func TestDockerfile_FileWithoutStages(t *testing.T) {
	for name, content := range map[string]string{
		"empty file":       "",
		"arguments only":   "ARG VERSION=1\n",
		"steps only":       "ADD app.tar.gz /app\nUSER app\n",
		"not a Dockerfile": "services:\n  web:\n    image: nginx\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeFile(t, "Dockerfile", content)
			findings, err := NewDockerfileAnalyzer(path).
				Analyze(t.Context())
			assert.Error(t, err)
			assert.Empty(t, findings)
		})
	}
}
