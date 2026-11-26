package dashboard

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerServesEmbeddedDashboardAssets(t *testing.T) {
	handler := Handler()
	for _, path := range []string{"/", "/app.js", "/style.css"} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest("GET", path, nil)
		handler.ServeHTTP(recorder, request)
		if recorder.Code != 200 {
			t.Fatalf("GET %s returned %d", path, recorder.Code)
		}
		if recorder.Body.Len() == 0 {
			t.Fatalf("GET %s returned an empty asset", path)
		}
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(recorder.Body.String(), "Proxy Rotation Manager") {
		t.Fatal("dashboard index does not contain the expected application title")
	}
}
