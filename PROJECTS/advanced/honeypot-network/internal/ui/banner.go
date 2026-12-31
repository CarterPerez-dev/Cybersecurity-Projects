/*
©AngelaMos | 2026
banner.go

ASCII art banner for the hive honeypot network CLI

Version is the same number as ToolVersion in constants.go and Version in
types.go, and no test compares them.
*/

package ui

import "fmt"

func PrintBanner() {
	art := `
  ██╗  ██╗██╗██╗   ██╗███████╗
  ██║  ██║██║██║   ██║██╔════╝
  ███████║██║██║   ██║█████╗
  ██╔══██║██║╚██╗ ██╔╝██╔══╝
  ██║  ██║██║ ╚████╔╝ ███████╗
  ╚═╝  ╚═╝╚═╝  ╚═══╝  ╚══════╝`

	fmt.Println(Cyan(art))
	fmt.Printf(
		"  %s %s\n\n",
		Dim("honeypot network"),
		Dim("v"+Version),
	)
}

const Version = "0.1.0"
