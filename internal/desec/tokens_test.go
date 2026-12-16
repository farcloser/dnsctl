package desec_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mycophonic/primordium/network/transporter"

	"github.com/farcloser/dnsctl/internal/desec"
)

// A token is created by one request, on a client that retries every other:
// deSEC made the token before its answer was lost, and a second request
// would make a second one. The same client does send a read again.
func TestATokenIsCreatedByOneRequest(t *testing.T) {
	t.Parallel()

	for name, lose := range map[string]func(http.ResponseWriter){
		"a gateway's error": func(w http.ResponseWriter) { http.Error(w, "bad gateway", http.StatusBadGateway) },
		"a dropped connection": func(w http.ResponseWriter) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				return
			}

			if conn, _, err := hijacker.Hijack(); err == nil {
				_ = conn.Close()
			}
		},
	} {
		var creations, reads atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost:
				creations.Add(1)
				lose(w)
			case reads.Add(1) == 1:
				lose(w)
			default:
				_, _ = w.Write([]byte(`[{"id": "1", "name": "infra-plan"}]`))
			}
		}))
		t.Cleanup(srv.Close)

		client := transporter.NewClient(transporter.Options{MaxRetries: 3, InitialBackoff: time.Millisecond})
		t.Cleanup(client.CloseIdleConnections)

		admin, err := desec.NewAdmin(client, srv.URL+"/api/v1/", "admin")
		if err != nil {
			t.Fatal(err)
		}

		if _, err = admin.CreateToken(t.Context(), desec.TokenSpec{Name: "infra-plan"}); err == nil ||
			creations.Load() != 1 {
			t.Errorf("%s: CreateToken = %v, after %d requests, want an error after 1", name, err, creations.Load())
		}

		if held, readErr := admin.Tokens(t.Context()); readErr != nil || len(held) != 1 || reads.Load() != 2 {
			t.Errorf(
				"%s: Tokens = %v, %v, after %d requests, want the tokens after 2",
				name,
				held,
				readErr,
				reads.Load(),
			)
		}
	}
}
