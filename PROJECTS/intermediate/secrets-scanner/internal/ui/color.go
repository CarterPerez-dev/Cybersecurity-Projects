/*
©AngelaMos | 2026
color.go

Terminal color and text style functions wrapping fatih/color

Provides package-level sprint functions for every color, bold, italic,
underline, and combined style used across the CLI output. All functions
wrap color.New(...).SprintFunc() so they work as drop-in string formatters.
color.NoColor disables everything when --no-color is passed.

Connects to:
  reporter/terminal.go - uses color functions for findings and the summary
  ui/banner.go - uses Red, Blue, White, WhiteItalic for banner rendering
  ui/spinner.go - uses CyanBold, HiMagenta for spinner animation
  cli/root.go, cli/init.go, cli/config.go - use Red, CyanBold, HiGreen, etc.
  engine/pipeline.go - uses Dim for the file list of verbose mode
*/

package ui

import "github.com/fatih/color"

var (
	Black   = color.New(color.FgBlack).SprintFunc()
	Red     = color.New(color.FgRed).SprintFunc()
	Green   = color.New(color.FgGreen).SprintFunc()
	Yellow  = color.New(color.FgYellow).SprintFunc()
	Blue    = color.New(color.FgBlue).SprintFunc()
	Magenta = color.New(color.FgMagenta).SprintFunc()
	Cyan    = color.New(color.FgCyan).SprintFunc()
	White   = color.New(color.FgWhite).SprintFunc()

	HiBlack   = color.New(color.FgHiBlack).SprintFunc()
	HiRed     = color.New(color.FgHiRed).SprintFunc()
	HiGreen   = color.New(color.FgHiGreen).SprintFunc()
	HiYellow  = color.New(color.FgHiYellow).SprintFunc()
	HiBlue    = color.New(color.FgHiBlue).SprintFunc()
	HiMagenta = color.New(color.FgHiMagenta).SprintFunc()
	HiCyan    = color.New(color.FgHiCyan).SprintFunc()
	HiWhite   = color.New(color.FgHiWhite).SprintFunc()

	RedBold = color.New(
		color.FgRed, color.Bold,
	).SprintFunc()
	GreenBold = color.New(
		color.FgGreen, color.Bold,
	).SprintFunc()
	YellowBold = color.New(
		color.FgYellow, color.Bold,
	).SprintFunc()
	BlueBold = color.New(
		color.FgBlue, color.Bold,
	).SprintFunc()
	MagentaBold = color.New(
		color.FgMagenta, color.Bold,
	).SprintFunc()
	CyanBold = color.New(
		color.FgCyan, color.Bold,
	).SprintFunc()
	WhiteBold = color.New(
		color.FgWhite, color.Bold,
	).SprintFunc()
	HiRedBold = color.New(
		color.FgHiRed, color.Bold,
	).SprintFunc()
	HiMagentaBold = color.New(
		color.FgHiMagenta, color.Bold,
	).SprintFunc()
	HiBlueBold = color.New(
		color.FgHiBlue, color.Bold,
	).SprintFunc()
	HiCyanBold = color.New(
		color.FgHiCyan, color.Bold,
	).SprintFunc()

	Dim = color.New(
		color.Faint,
	).SprintFunc()
	DimItalic = color.New(
		color.Faint, color.Italic,
	).SprintFunc()

	CyanItalic = color.New(
		color.FgCyan, color.Italic,
	).SprintFunc()
	MagentaItalic = color.New(
		color.FgMagenta, color.Italic,
	).SprintFunc()
	RedItalic = color.New(
		color.FgRed, color.Italic,
	).SprintFunc()
	GreenItalic = color.New(
		color.FgGreen, color.Italic,
	).SprintFunc()
	WhiteItalic = color.New(
		color.FgWhite, color.Italic,
	).SprintFunc()
	HiBlackItalic = color.New(
		color.FgHiBlack, color.Italic,
	).SprintFunc()
	BlueItalic = color.New(
		color.FgBlue, color.Italic,
	).SprintFunc()
	HiBlueItalic = color.New(
		color.FgHiBlue, color.Italic,
	).SprintFunc()
	YellowItalic = color.New(
		color.FgYellow, color.Italic,
	).SprintFunc()

	CyanUnderline = color.New(
		color.FgCyan, color.Underline,
	).SprintFunc()
	MagentaUnderline = color.New(
		color.FgMagenta, color.Underline,
	).SprintFunc()
	HiGreenUnderline = color.New(
		color.FgHiGreen, color.Underline,
	).SprintFunc()

	HiCyanItalic = color.New(
		color.FgHiCyan, color.Italic,
	).SprintFunc()
	HiCyanBoldItalic = color.New(
		color.FgHiCyan, color.Bold, color.Italic,
	).SprintFunc()
	HiMagentaBoldItalic = color.New(
		color.FgHiMagenta, color.Bold, color.Italic,
	).SprintFunc()
	HiRedBoldItalic = color.New(
		color.FgHiRed, color.Bold, color.Italic,
	).SprintFunc()

	HiBlackCrossed = color.New(
		color.FgHiBlack, color.CrossedOut,
	).SprintFunc()
)
