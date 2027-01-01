/*
©AngelaMos | 2026
types.go

The token types as the API lists them

The form shows them in this order and with these names, but not with these
descriptions. It has its own in TOKEN_BLURB (copy.ts). A type that this server
cannot make is disabled. The form then shows the reason, and CreateToken sends
it to anybody who asks for such a token.

Key exports:
  TypeDescriptor, TypeDescriptors - One entry, and the whole list

Connects to:
  handler.go - GetTypes() sends the list, CreateToken() the reason
  registry.go - Disabled() has the reasons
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

func TypeDescriptors(disabled map[Type]string) []TypeDescriptor {
	descriptors := []TypeDescriptor{
		{
			Type:         TypeWebbug,
			Name:         "Web Bug",
			Description:  "Small visible JPEG that fires when fetched. Embed in HTML emails or web pages.",
			ArtifactKind: string(KindURL),
		},
		{
			Type:         TypeSlowRedirect,
			Name:         "Slow Redirect",
			Description:  "Browser-fingerprinting page that redirects to a destination URL after collecting client metadata.",
			ArtifactKind: string(KindURL),
		},
		{
			Type:         TypeDocx,
			Name:         "Microsoft Word Document",
			Description:  "DOCX whose footer links an image on this server, fetched when the document opens.",
			ArtifactKind: string(KindFile),
		},
		{
			Type:         TypePDF,
			Name:         "PDF Document",
			Description:  "PDF with an /AA open-action URI that fires in Adobe Acrobat Reader.",
			ArtifactKind: string(KindFile),
		},
		{
			Type:         TypeKubeconfig,
			Name:         "Kubernetes Config",
			Description:  "kubeconfig pointing kubectl at a fake K8s API server that records every request.",
			ArtifactKind: string(KindText),
		},
		{
			Type:         TypeEnvfile,
			Name:         ".env File",
			Description:  "Plausible production .env with shuffled bait credentials and an embedded canary URL.",
			ArtifactKind: string(KindText),
		},
		{
			Type:         TypeMySQL,
			Name:         "MySQL Connection String",
			Description:  "Fake MySQL server that refuses every login and records those with the user name from the connection string.",
			ArtifactKind: string(KindConnectionString),
		},
	}
	for i := range descriptors {
		reason, isDisabled := disabled[descriptors[i].Type]
		descriptors[i].Enabled = !isDisabled
		descriptors[i].DisabledReason = reason
	}
	return descriptors
}
