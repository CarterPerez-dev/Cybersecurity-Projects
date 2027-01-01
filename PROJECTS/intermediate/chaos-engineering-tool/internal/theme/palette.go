/*
©AngelaMos | 2026
palette.go

The colors of khaos, named after what they stand for

Four outcomes of a run share the color of a kind of message: held is violet like
OK, denied is orange like a warning, and permitted and crashed are red like an
error.

Connects to:
  gradient.go - blends the brand colors, and puts one color on a text
  experiment.go (cli) - directionColor() picks the color of a verdict
  doctor.go (cli), targets.go, print.go, banner.go - use the others
*/

package theme

type Color string

const (
	BrandDeep  Color = "#4805FF"
	BrandLight Color = "#946EFF"
)

const (
	TextBright Color = "#E9E6F5"
	TextNormal Color = "#C4C0D6"
	TextDim    Color = "#8B86A6"
	TextFaint  Color = "#46425F"
)

const (
	StatusOK    Color = "#946EFF"
	StatusWarn  Color = "#D98C1E"
	StatusError Color = "#CE2417"
)

const (
	StateHeld         Color = "#946EFF"
	StateDenied       Color = "#D98C1E"
	StatePermitted    Color = "#CE2417"
	StateCrashed      Color = "#CE2417"
	StateUndetermined Color = "#5A63A8"
)

const Frame Color = "#39346B"
