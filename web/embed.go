// Package web holds the standalone web interface, embedded into the binary: the page
// templates (Go html/template), the app's own scripts and styles (static/), and the PK95
// Design package (ui/, an unchanged copy of pk95design/ui with only this app's logo and
// drawing).
package web

import "embed"

// FS contains templates/, static/ and ui/.
//
//go:embed templates static ui
var FS embed.FS
