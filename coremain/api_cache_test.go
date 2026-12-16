package coremain

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

type testCacheFlusher func() error

func (f testCacheFlusher) FlushCache() error { return f() }

type testFastCacheFlusher func() (func() error, func())

func (f testFastCacheFlusher) BeginFastCacheFlush() (func() error, func()) { return f() }

func TestFlushAllCachesPausesFastCachesAndReportsPartialFailures(t *testing.T) {
	var calls []string
	plugins := map[string]any{
		"ordinary": testCacheFlusher(func() error {
			calls = append(calls, "ordinary clear")
			return errors.New("dump failed")
		}),
		"fast": testFastCacheFlusher(func() (func() error, func()) {
			calls = append(calls, "fast pause")
			return func() error {
				calls = append(calls, "fast clear")
				return errors.New("kernel clear failed")
			}, func() { calls = append(calls, "fast resume") }
		}),
		"other": testCacheFlusher(func() error {
			calls = append(calls, "other clear")
			return nil
		}),
	}
	m := NewTestMosdnsWithPlugins(plugins)
	registerCacheAPI(m.httpMux, m)
	reply := httptest.NewRecorder()
	m.httpMux.ServeHTTP(reply, httptest.NewRequest(http.MethodPost, "/api/v1/cache/flush", nil))
	want := []string{"fast pause", "ordinary clear", "other clear", "fast clear", "fast resume"}
	if !slices.Equal(calls, want) {
		t.Fatalf("flush order = %v, want %v", calls, want)
	}
	if reply.Code != http.StatusInternalServerError || !strings.Contains(reply.Body.String(), `cache "ordinary": dump failed`) ||
		!strings.Contains(reply.Body.String(), `UDP fast cache "fast": kernel clear failed`) {
		t.Fatalf("flush reply = %d %q, want both failures", reply.Code, reply.Body.String())
	}
}
