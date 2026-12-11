// Package web holds the standalone web interface, embedded into the binary: the page
// templates (Go html/template), the app's own script and the PK95 UI kit (ui/, a copy of
// ui-kit/dist of a PK95 Core release).
package web

import "embed"

// FS contains templates/, static/ and ui/.
//
//go:embed templates static ui
var FS embed.FS
