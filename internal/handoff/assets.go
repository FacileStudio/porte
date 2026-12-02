package handoff

import (
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"strings"
)

// faces is muse's bundled Magnetik, the cuts this page draws: Regular for
// body copy and Medium for the name and heading. The files are embedded rather
// than fetched because a loopback page is served by a CLI binary on 127.0.0.1,
// and a page that waits on the network is a page that breaks on the laptop
// whose network is what the user is fixing. Bold is left out: nothing here is
// set in it.
//
//go:embed fonts/Magnetik-Regular.woff2 fonts/Magnetik-Medium.woff2
var faces embed.FS

// fontCSS is the @font-face block, built once. It is template.CSS because the
// data URIs are this package's own bytes, not input, and html/template would
// otherwise refuse a url() it cannot vet.
var fontCSS = template.CSS(face("Regular", "400") + face("Medium", "500 600"))

// face is one @font-face rule with its file inlined as a data URI. A cut
// that is missing from the embed gives no rule, and the page falls back to the
// platform stack rather than failing to render.
func face(cut, weight string) string {
	data, err := faces.ReadFile("fonts/Magnetik-" + cut + ".woff2")
	if err != nil {
		return ""
	}
	return fmt.Sprintf("@font-face{font-family:'Magnetik';font-weight:%s;font-style:normal;font-display:swap;"+
		"src:url(data:font/woff2;base64,%s) format('woff2')}", weight, base64.StdEncoding.EncodeToString(data))
}

// logo is the image source for a page, or "" for none.
//
// An SVG the CLI ships is inlined as a data URI: it needs no network, and an
// SVG loaded through <img> runs no script, so the bytes cannot act on the
// page. Only an SVG document is inlined; anything else is dropped rather than
// labelled image/svg+xml and left for the browser to guess at. A LogoURL
// stays a plain string, so html/template still vets its scheme.
func logo(page Page) any {
	if isSVG(page.LogoSVG) {
		return template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(page.LogoSVG))
	}
	return page.LogoURL
}

// isSVG reports whether data looks like an SVG document.
func isSVG(data []byte) bool {
	return len(data) > 0 && strings.Contains(string(data), "<svg")
}
