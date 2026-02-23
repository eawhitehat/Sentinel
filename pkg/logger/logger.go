package logger

import (
	"fmt"
	"time"

	"github.com/fatih/color"
)

var Verbose bool

var (
	green   = color.New(color.FgGreen).SprintFunc()
	red     = color.New(color.FgRed).SprintFunc()
	yellow  = color.New(color.FgYellow).SprintFunc()
	cyan    = color.New(color.FgCyan).SprintFunc()
	magenta = color.New(color.FgMagenta).SprintFunc()
	bold    = color.New(color.Bold).SprintFunc()
)

func timestamp() string {
	return time.Now().Format("15:04:05")
}

// Info logs informational messages
func Info(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Printf("%s %s %s\n", cyan("["+timestamp()+"]"), green("[+]"), msg)
}

// Warn logs warning messages
func Warn(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Printf("%s %s %s\n", cyan("["+timestamp()+"]"), yellow("[!]"), msg)
}

// Error logs error messages
func Error(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Printf("%s %s %s\n", cyan("["+timestamp()+"]"), red("[-]"), msg)
}

// Phase logs a scan phase header
func Phase(phase int, name string) {
	fmt.Printf("\n%s %s %s\n", cyan("["+timestamp()+"]"), magenta(fmt.Sprintf("[Phase %d]", phase)), bold(name))
	fmt.Println("─────────────────────────────────────────────")
}

// Debug logs only when Verbose is enabled
func Debug(format string, args ...interface{}) {
	if !Verbose {
		return
	}
	msg := fmt.Sprintf(format, args...)
	fmt.Printf("%s %s %s\n", cyan("["+timestamp()+"]"), yellow("[DBG]"), msg)
}

// Result logs a finding with severity coloring
func Result(severity, url, desc string) {
	var sevColor func(a ...interface{}) string
	switch severity {
	case "Critical":
		sevColor = color.New(color.FgRed, color.Bold).SprintFunc()
	case "High":
		sevColor = red
	case "Medium":
		sevColor = yellow
	case "Low":
		sevColor = cyan
	default:
		sevColor = color.New(color.FgWhite).SprintFunc()
	}
	fmt.Printf("  %s  %-50s  %s\n", sevColor(fmt.Sprintf("%-8s", severity)), url, desc)
}

// Banner prints the Sentinel ASCII banner
func Banner() {
	banner := `
   ____            _   _            _
  / ___|  ___ _ __ | |_(_)_ __   ___| |
  \___ \ / _ \ '_ \| __| | '_ \ / _ \ |
   ___) |  __/ | | | |_| | | | |  __/ |
  |____/ \___|_| |_|\__|_|_| |_|\___|_|
                                    v2.0
  Advanced Blackbox Security Scanner
  ─────────────────────────────────────
`
	fmt.Print(magenta(banner))
}
