// Package webassets embeds templates and static files into the binary.
package webassets

import "embed"

// FS holds templates/ and static/. Nothing is loaded from a CDN.
//
//go:embed templates static
var FS embed.FS
