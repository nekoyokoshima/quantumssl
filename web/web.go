// Package web holds the portal's templates and static assets (plan §2). They live here, not in
// internal/server, because go:embed cannot reach parent directories (SPEC §4 layout).
package web

import "embed"

// Templates are the html/template files: layout.html plus one file per page.
//
//go:embed templates/*.html
var Templates embed.FS

// Static are the assets served under /static/.
//
//go:embed static/*
var Static embed.FS
