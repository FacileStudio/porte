// Package handoff renders the two pages porte puts in front of a human itself.
//
// Almost nothing in a login is porte's to draw. A successful callback redirects
// to OIDC_SUCCESS_URL and a failed one to the app's own login page, which is
// what Config.LoginFailure exists for: an app owns its own chrome, and a
// library that renders over it is a library that ships a second design system
// nobody asked for.
//
// Two moments cannot be handed back that way. A CLI login with no loopback
// listener has to show the one-time code somewhere, and a CLI's own loopback
// listener has to say something once the browser lands on 127.0.0.1. Neither
// has an app page to redirect to. Both were unstyled defaults until this
// package, which is the divergence it closes: the failure path had been given
// a real page and the success path had not.
//
// The markup lives in one package because it is served from two processes.
// porte/oidc serves it from the app's API and porte/loopback serves it from
// inside every CLI binary, and two copies of a page become two pages the first
// time only one of them is edited.
//
// It depends on the standard library and nothing else, because porte/loopback
// is linked into CLI binaries. A CLI that opens a browser and waits on a socket
// must not compile go-oidc, oauth2, chi or a database driver to do it.
package handoff

import (
	_ "embed"
	"html/template"
	"net/http"
)

// Page is everything the template renders. It is one struct for both pages
// because they are one page: a refusal that looked different from a success
// would be a second thing to keep in step, and the only real difference is a
// colour and a heading.
type Page struct {
	// AppName is the tool the page belongs to, "Courrier" or "Journal". A
	// page that names nobody is one a user cannot tell from any other
	// process that asked them to sign in, so it is never empty by the time
	// it reaches the template.
	AppName string

	// LogoURL is the image beside the name. Empty draws no image at all,
	// and an image that fails to load removes itself, so neither a missing
	// file nor an app that serves no logo leaves a broken icon behind.
	LogoURL string

	// LogoSVG is the app's mark as an SVG document, inlined into the page.
	// It wins over LogoURL, and it is what a CLI sets: the loopback page is
	// served from 127.0.0.1 and must not wait on the network for its logo.
	LogoSVG []byte

	// Heading and Body are the message. Body carries the sentence a user
	// acts on; Hint is the smaller line under the card, for what happens
	// next rather than what just happened.
	Heading string
	Body    string
	Hint    string

	// Code is the one-time login code, shown with a copy button. Empty
	// omits the block entirely, which is what every page but the code page
	// wants.
	Code string

	// Warn colours the body as a refusal. It is presentation only: the
	// status code is the caller's, and nothing here decides it.
	Warn bool
}

// Write renders page to w under status.
//
// It sets the content type and stops there. Cache-Control belongs to the
// caller because only the caller knows whether the page carries a credential:
// the code page does and answers no-store, as OAuth 2.1 §7.1 requires of any
// response carrying one, and a loopback page does not.
//
// A render that fails has already written part of a page, so there is nothing
// left to say to the browser and no error worth returning to a handler that
// could not act on it either.
func Write(w http.ResponseWriter, status int, page Page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = tmpl.Execute(w, page)
}

// markup is the page, kept in its own file so the template reads as HTML.
//
//go:embed page.html
var markup string

// tmpl is the markup. It is html/template rather than text/template because
// AppName and Code reach it from configuration and from a token generator, and
// contextual escaping is what keeps either from ending the script block that
// follows them.
//
// The copy button degrades on purpose: navigator.clipboard is unavailable over
// plain http on every browser but localhost, and the code page is reached over
// https while the loopback pages are localhost, so the textarea fallback is
// the path that runs when neither holds.
var tmpl = template.Must(template.New("handoff").Funcs(template.FuncMap{
	"fonts": func() template.CSS { return fontCSS },
	"logo":  logo,
}).Parse(markup))
