package loopback_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/FacileStudio/porte/loopback"
)

func TestWritePageDrawsTheSharedPage(t *testing.T) {
	recorder := httptest.NewRecorder()
	loopback.WritePage(recorder, http.StatusOK, loopback.Page{
		AppName: "Opus",
		LogoSVG: []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`),
		Heading: "Signed in",
	})
	page := recorder.Body.String()
	if !strings.Contains(page, "<span>Opus</span>") || !strings.Contains(page, `<img src="data:image/svg`) {
		t.Errorf("the shared page is missing its name or logo:\n%.300s", page)
	}
}
