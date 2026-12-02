package agent

import (
	"io"
	"net/url"
	"strings"
	"sync"
)

// Counts actual HTTP exchanges, including the lifetime of streaming bodies.
// A busy endpoint is not evidence of a failed connection test.
var modelActivity = struct {
	sync.Mutex
	calls map[string]int
}{calls: map[string]int{}}

func endpointKey(base string) string {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

func EndpointActiveCalls(base string) int {
	key := endpointKey(base)
	modelActivity.Lock()
	defer modelActivity.Unlock()
	return modelActivity.calls[key]
}

func beginEndpointCall(base string) func() {
	key := endpointKey(base)
	if key == "" {
		return func() {}
	}
	modelActivity.Lock()
	modelActivity.calls[key]++
	modelActivity.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			modelActivity.Lock()
			defer modelActivity.Unlock()
			modelActivity.calls[key]--
			if modelActivity.calls[key] == 0 {
				delete(modelActivity.calls, key)
			}
		})
	}
}

type activeModelBody struct {
	io.ReadCloser
	done func()
}

func (b *activeModelBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.done()
	}
	return n, err
}
func (b *activeModelBody) Close() error { defer b.done(); return b.ReadCloser.Close() }
