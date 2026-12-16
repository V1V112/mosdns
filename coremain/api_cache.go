package coremain

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"

	"github.com/go-chi/chi/v5"
)

// CacheFlusher is implemented by plugins that own DNS caches.
type CacheFlusher interface {
	FlushCache() error
}

type fastCacheFlusher interface {
	BeginFastCacheFlush() (clear func() error, resume func())
}

func registerCacheAPI(router *chi.Mux, m *Mosdns) {
	var flushMu sync.Mutex
	router.Post("/api/v1/cache/flush", func(w http.ResponseWriter, r *http.Request) {
		if !m.PluginsLoaded() {
			http.Error(w, "plugins are still loading", http.StatusServiceUnavailable)
			return
		}
		flushMu.Lock()
		defer flushMu.Unlock()
		if r.Context().Err() != nil {
			return
		}
		if err := flushPluginCaches(m.pluginsSnapshot()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func flushPluginCaches(plugins map[string]any) error {
	tags := make([]string, 0, len(plugins))
	for tag := range plugins {
		tags = append(tags, tag)
	}
	slices.Sort(tags)

	fastFlushes := make(map[string]func() error)
	for _, tag := range tags {
		if plugin, ok := plugins[tag].(fastCacheFlusher); ok {
			if clear, resume := plugin.BeginFastCacheFlush(); clear != nil {
				fastFlushes[tag] = clear
				defer resume()
			}
		}
	}
	var failures []error
	for _, tag := range tags {
		if plugin, ok := plugins[tag].(CacheFlusher); ok {
			if err := plugin.FlushCache(); err != nil {
				failures = append(failures, fmt.Errorf("cache %q: %w", tag, err))
			}
		}
	}
	for _, tag := range tags {
		if clear := fastFlushes[tag]; clear != nil {
			if err := clear(); err != nil {
				failures = append(failures, fmt.Errorf("UDP fast cache %q: %w", tag, err))
			}
		}
	}
	return errors.Join(failures...)
}
