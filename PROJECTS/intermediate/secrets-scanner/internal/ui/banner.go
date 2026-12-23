/*
©AngelaMos | 2026
banner.go

ASCII art banner renderer with optional anime art decoration

Defines the "portia" ASCII wordmark and an optional decorative block-art panel.
PrintBanner renders just the wordmark with a subtitle rule; PrintBannerWithArt
adds the full art block beneath it. Banner and art lines cycle through color
arrays for alternating red/blue styling. The caller picks the stream: help
goes to stdout, a scan keeps stdout for its report and uses stderr.

Key exports:
  PrintBanner - wordmark banner for subcommand help pages and scan start
  PrintBannerWithArt - full banner with decorative art for root help

Connects to:
  ui/color.go - uses Red, Blue, White, WhiteItalic, HiWhite for styling
  ui/symbol.go - uses HRule for the divider line
  cli/root.go - calls PrintBannerWithArt for root help, PrintBanner for subcommands
  cli/scan.go, cli/git.go - call PrintBanner at scan start
*/

package ui

import (
	"fmt"
	"io"
	"strings"
)

var portiaBanner = []string{
	"                                             ",
	"░░░░░░   ░░░░░░  ░░░░░░  ░░░░░░░░ ░░  ░░░░░  ",
	"▒▒   ▒▒ ▒▒    ▒▒ ▒▒   ▒▒    ▒▒    ▒▒ ▒▒   ▒▒ ",
	"▒▒▒▒▒▒  ▒▒    ▒▒ ▒▒▒▒▒▒     ▒▒    ▒▒ ▒▒▒▒▒▒▒ ",
	"▓▓      ▓▓    ▓▓ ▓▓   ▓▓    ▓▓    ▓▓ ▓▓   ▓▓ ",
	"██       ██████  ██   ██    ██    ██ ██   ██ ",
	"",
}

var bannerColors = []func(a ...any) string{
	Red,
	Blue,
	Red,
	Blue,
	Red,
}

var animeArt = []string{
	"⣿⣿⣿⣿⣿⣷⣿⣿⣿⡅⡹⢿⠆⠙⠋⠉⠻⠿⣿⣿⣿⣿⣿⣿⣮⠻⣦⡙⢷⡑⠘⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣌⠡⠌⠂⣙⠻⣛⠻⠷⠐⠈⠛⢱⣮⣷⣽⣿",
	"⣿⣿⣿⣿⡇⢿⢹⣿⣶⠐⠁⠀⣀⣠⣤⠄⠀⠀⠈⠙⠻⣿⣿⣿⣦⣵⣌⠻⣷⢝⠦⠚⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⢟⣻⣿⣊⡃⠀⣙⠿⣿⣿⣿⣎⢮⡀⢮⣽⣿⣿",
	"⢿⣿⣿⣿⣧⡸⡎⡛⡩⠖⠀⣴⣿⣿⣿⠀⠀⠀⠀⠸⠇⠀⠙⢿⣿⣿⣿⣷⣌⢷⣑⢷⣄⠻⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⣫⠶⠛⠉⠀⠁⠀⠈⠈⠀⠠⠜⠻⣿⣆⢿⣼⣿⣿⣿",
	"⢐⣿⣿⣿⣿⣧⢧⣧⢻⣦⢀⣹⣿⣿⣿⣇⠀⠄⠀⠀⠀⡀⠀⠈⢻⣿⣿⣿⣿⣷⣝⢦⡹⠷⡙⢿⣿⣿⣿⣿⣿⣿⣿⣿⠈⠁⠀⠀⠀⠁⠀⠀⠀⠱⣶⣄⡀⠀⠈⠛⠜⣿⣿⣿⣿",
	"⠀⠊⢫⣿⣏⣿⡌⣼⣄⢫⡌⣿⣿⣿⣿⣿⣦⡈⠲⣄⣤⣤⡡⢀⣠⣿⣿⣿⣿⣿⣿⣷⣼⣍⢬⣦⡙⣿⣿⣿⣿⣿⣯⢁⡄⠀⡀⡀⠀⠄⢈⣠⢪⠀⣿⣿⣿⣦⠀⢉⢂⠹⡿⣿⣿",
	"⠀⠀⠄⢹⢃⢻⣟⠙⣿⣦⠱⢻⣿⣿⣿⣿⣿⣿⣷⣬⣍⣭⣥⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⡙⢿⣼⡿⣿⣿⣿⣿⣿⣷⣄⠘⣱⢦⣤⡴⡿⢈⣼⣿⣿⣿⣇⣴⣶⣮⣅⢻⣿⡏",
	"⠀⠀⠈⠹⣇⢡⢿⡆⠻⣿⣷⠀⢻⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣍⡻⣿⣟⣻⣿⣿⣿⣿⣷⣦⣥⣬⣤⣴⣾⣿⣿⣿⣿⣷⣿⣿⣿⣿⣷⡜⠃",
	"⠀⠀⠀⢀⣘⠈⢂⠃⣧⡹⣿⣷⡄⠙⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣮⣅⡙⢿⣟⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠋⡕⠂",
	"⠀⠀⠀⠀⠀⠀⠛⢷⣜⢷⡌⠻⣿⣿⣦⣝⣻⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣯⣹⣷⣦⣹⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠉⠃⠀",
}

var artColors = []func(a ...any) string{
	Blue,
	Blue,
	Blue,
	Red,
	Red,
	Red,
	Blue,
	Blue,
	Blue,
}

const tagline = "Secrets scanner for git repos and config files"

func PrintBanner(w io.Writer) {
	var b strings.Builder
	b.WriteString("\n\n")
	writeColored(&b, portiaBanner, bannerColors)
	fmt.Fprintf(&b, "  %s\n", HiWhite(HRule(52)))
	fmt.Fprintf(&b, "  %s\n\n", WhiteItalic(tagline))
	fmt.Fprint(w, b.String()) //nolint:errcheck
}

func PrintBannerWithArt(w io.Writer) {
	var b strings.Builder
	b.WriteString("\n")
	writeColored(&b, portiaBanner, bannerColors)
	fmt.Fprintf(&b, "  %s\n", White(HRule(64)))
	fmt.Fprintf(&b, "  %s\n\n", WhiteItalic(tagline))
	writeColored(&b, animeArt, artColors)
	b.WriteString("\n")
	fmt.Fprint(w, b.String()) //nolint:errcheck
}

func writeColored(
	b *strings.Builder,
	lines []string,
	colors []func(a ...any) string,
) {
	for i, line := range lines {
		fmt.Fprintf(b, "  %s\n", colors[i%len(colors)](line))
	}
}
