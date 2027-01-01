/*
©AngelaMos | 2026
types.go

The token types as the API lists them

The form shows them in this order and with these names, but not with these
descriptions. It has its own in TOKEN_BLURB (copy.ts). While the MySQL listener
is off, mysql is disabled. The form then shows the reason, and CreateToken sends
it to anybody who asks for such a token.

Key exports:
  TypeDescriptor, TypeDescriptors - One entry, and the whole list

Connects to:
  handler.go - GetTypes() sends the list, CreateToken() the reason
  registry_test.go - compares the text about the web bug with the picture
  token.ts - typeDescriptorSchema has to change together with TypeDescriptor
*/

package token

type TypeDescriptor struct {
	Type           Type   `json:"type"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	ArtifactKind   string `json:"artifact_kind"`
	Enabled        bool   `json:"enabled"`
	DisabledReason string `json:"disabled_reason,omitempty"`
}

const mysqlDisabledReason = "Needs the MySQL listener (MYSQL_FAKE_ENABLED=true) and a TCP port attackers can reach. Cloudflare Tunnel does not carry raw TCP."

func TypeDescriptors(mysqlEnabled bool) []TypeDescriptor {
	descriptors := []TypeDescriptor{
		{
			Type:         TypeWebbug,
			Name:         "Web Bug",
			Description:  "Small visible JPEG that fires when fetched. Embed in HTML emails or web pages.",
			ArtifactKind: string(KindURL),
			Enabled:      true,
		},
		{
			Type:         TypeSlowRedirect,
			Name:         "Slow Redirect",
			Description:  "Browser-fingerprinting page that redirects to a destination URL after collecting client metadata.",
			ArtifactKind: string(KindURL),
			Enabled:      true,
		},
		{
			Type:         TypeDocx,
			Name:         "Microsoft Word Document",
			Description:  "DOCX whose footer links an image on this server, fetched when the document opens.",
			ArtifactKind: string(KindFile),
			Enabled:      true,
		},
		{
			Type:         TypePDF,
			Name:         "PDF Document",
			Description:  "PDF with an /AA open-action URI that fires in Adobe Acrobat Reader.",
			ArtifactKind: string(KindFile),
			Enabled:      true,
		},
		{
			Type:         TypeKubeconfig,
			Name:         "Kubernetes Config",
			Description:  "kubeconfig pointing kubectl at a fake K8s API server that records every request.",
			ArtifactKind: string(KindText),
			Enabled:      true,
		},
		{
			Type:         TypeEnvfile,
			Name:         ".env File",
			Description:  "Plausible production .env with shuffled bait credentials and an embedded canary URL.",
			ArtifactKind: string(KindText),
			Enabled:      true,
		},
		{
			Type:         TypeMySQL,
			Name:         "MySQL Connection String",
			Description:  "Fake MySQL endpoint that records any authentication attempt.",
			ArtifactKind: string(KindConnectionString),
			Enabled:      mysqlEnabled,
		},
	}
	if !mysqlEnabled {
		descriptors[len(descriptors)-1].DisabledReason = mysqlDisabledReason
	}
	return descriptors
}
