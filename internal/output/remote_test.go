package output

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestElasticContractAndRedirectIsolation(t *testing.T) {
	requests := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++ }))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/base/index/whatwebresult" {
			t.Error(r.Method, r.URL)
		}
		var value map[string]any
		if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
			t.Error(err)
		}
		if value["target"] != "http://example.test/" || value["date"] == nil {
			t.Error(value)
		}
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	writer, err := NewElastic(server.URL+"/base", "index")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := writer.Write(t.Context(), NewRecord("http://example.test/", 200, nil)); err == nil {
		t.Fatal("redirect not reported")
	}
	if requests != 0 {
		t.Fatal("backend redirect followed")
	}
}
func TestPatternOptionsSurviveVerboseJSON(t *testing.T) {
	got := jsonValue(map[string]any{"regexp": "foo", "options": float64(5)})
	if got != "(?mi-x:foo)" {
		t.Fatal(got)
	}
}
