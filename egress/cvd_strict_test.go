package egress

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStrictCVDModeForbidsAggressiveProfile(t *testing.T) {
	t.Setenv("ARTEX_STRICT_SCOPE_COMPANY", "NCSC-NL")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "ARTEX-CVD-Research/1.0")

	if !StrictCVDMode() {
		t.Fatal("StrictCVDMode() = false, want true when ARTEX_STRICT_SCOPE_COMPANY is set")
	}
	if _, ok := ProfileByName("aggressive"); ok {
		t.Fatal(`ProfileByName("aggressive") succeeded in strict CVD mode, want rejected`)
	}
	t.Setenv("ARTEX_NOISE_PROFILE", "aggressive")
	if p := ProfileFromEnv(); p.Name != "quiet" || p.UserAgent != "ARTEX-CVD-Research/1.0" {
		t.Fatalf("ProfileFromEnv(aggressive in strict CVD) = %+v, want quiet with CVD UA", p)
	}

	prev := CurrentProfile()
	t.Cleanup(func() { SetProfile(prev) })
	g := SetProfile(Profiles["aggressive"])
	if g.Profile().Name != "quiet" {
		t.Fatalf("SetProfile(aggressive in strict CVD) = %q, want quiet", g.Profile().Name)
	}
}

func TestQuietGovernorRateLimitAndCVDUserAgentInMemory(t *testing.T) {
	t.Setenv("ARTEX_STRICT_SCOPE_COMPANY", "NCSC-NL")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "ARTEX-CVD-Research/1.0")

	p, ok := ProfileByName("quiet")
	if !ok {
		t.Fatal("quiet profile unavailable")
	}
	g := New(p)

	var (
		inflight     atomic.Int32
		peakInflight atomic.Int32
		hits         atomic.Int32
		uasMu        sync.Mutex
		uas          []string
	)
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cur := inflight.Add(1)
		for {
			prev := peakInflight.Load()
			if cur <= prev || peakInflight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inflight.Add(-1)
		hits.Add(1)
		uasMu.Lock()
		uas = append(uas, req.Header.Get("User-Agent"))
		uasMu.Unlock()
		time.Sleep(15 * time.Millisecond)
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("ok")),
			Request:    req,
		}, nil
	})

	client := &http.Client{Transport: g.Transport("cvd-test", base)}
	var wg sync.WaitGroup
	// Fire 5 concurrent requests against one host; quiet caps burst=4, RPS=2, MaxPerHost=1.
	start := time.Now()
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, "https://lab.rijksoverheid.nl/probe", nil)
			req.Header.Set("User-Agent", "curl/8.0.0") // generic UA must be overwritten
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("request failed: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	if hits.Load() != 5 {
		t.Fatalf("hits = %d, want 5", hits.Load())
	}
	if peakInflight.Load() > 1 {
		t.Fatalf("peak in-flight = %d, want <= 1 for quiet profile", peakInflight.Load())
	}
	// 5th request exceeds burst=4 at 2 RPS, so it must wait ~500ms (+ jitter).
	if elapsed < 350*time.Millisecond {
		t.Fatalf("elapsed = %v, expected quiet rate-limit pacing (>=350ms for 5th request)", elapsed)
	}
	for i, ua := range uas {
		if ua != "ARTEX-CVD-Research/1.0" {
			t.Errorf("request %d User-Agent = %q, want ARTEX-CVD-Research/1.0", i, ua)
		}
	}
}
