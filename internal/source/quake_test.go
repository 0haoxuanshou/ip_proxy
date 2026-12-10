package source

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

func newTestQuake(t *testing.T, apiURL string) (*Quake, *pool.Store) {
	t.Helper()
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	cfg := &config.Config{Sources: config.SourcesConfig{Quake: config.QuakeConfig{
		Enabled: true, Token: "test-token", APIURL: apiURL, Query: "q",
		SizePerPage: 10, MaxPages: 1, MaxQueriesPerDay: 10,
		ServiceTypeMap: []config.TypeMapRule{{Match: "socks5", Type: "socks5"}},
	}}}
	live := config.NewLive(cfg)
	return NewQuake(live, store, slog.New(slog.NewTextHandler(io.Discard, nil))), store
}

// 拉取失败（404/坏JSON/API错误码）一律不计入每日预算。
func TestQuakeFailedFetchNotCounted(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"http404", 404, "404 Not Found"},
		{"bad json", 200, "404 Not Found"},
		{"api error q3016", 200, `{"code":"q3016","message":"索引不存在","data":{}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				w.Write([]byte(c.body))
			}))
			defer srv.Close()
			q, _ := newTestQuake(t, srv.URL)
			_, err := q.Fetch(context.Background())
			if err == nil {
				t.Fatal("expected error")
			}
			if got := q.QueriesUsedToday(); got != 0 {
				t.Fatalf("failed fetch counted: budget=%d, want 0", got)
			}
		})
	}
}

// 成功查询（code 数字0 或字符串 q0000）才计预算，且节点正确解析。
func TestQuakeSuccessCountedAndParsed(t *testing.T) {
	for _, code := range []string{`0`, `"q0000"`} {
		t.Run("code="+code, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(`{"code":` + code + `,"message":"Successful.","data":[{"ip":"1.2.3.4","port":1080,"service":{"name":"socks5"},"location":{"country_cn":"中国","province_cn":"浙江","city_cn":"杭州"}}]}`))
			}))
			defer srv.Close()
			q, _ := newTestQuake(t, srv.URL)
			nodes, err := q.Fetch(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(nodes) != 1 || nodes[0].IP != "1.2.3.4" || nodes[0].Port != 1080 || nodes[0].Type != "socks5" {
				t.Fatalf("bad nodes: %+v", nodes)
			}
			if nodes[0].Country != "中国" || nodes[0].Province != "浙江" || nodes[0].City != "杭州" {
				t.Fatalf("bad geo: %+v", nodes[0])
			}
			if got := q.QueriesUsedToday(); got != 1 {
				t.Fatalf("budget=%d, want 1", got)
			}
			// 第二次成功查询 → 预算2
			q.Fetch(context.Background())
			if got := q.QueriesUsedToday(); got != 2 {
				t.Fatalf("budget after 2nd=%d, want 2", got)
			}
		})
	}
}

// 限流 q3005：自动重试一次，重试成功只计1次。
func TestQuakeRateLimitRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Write([]byte(`{"code":"q3005","message":"调用API过于频繁","data":{}}`))
			return
		}
		w.Write([]byte(`{"code":0,"message":"Successful.","data":[{"ip":"5.6.7.8","port":1080,"service":{"name":"socks5"}}]}`))
	}))
	defer srv.Close()
	q, _ := newTestQuake(t, srv.URL)
	nodes, err := q.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || calls.Load() != 2 {
		t.Fatalf("nodes=%d calls=%d, want 1/2", len(nodes), calls.Load())
	}
	if got := q.QueriesUsedToday(); got != 1 {
		t.Fatalf("budget=%d, want 1 (rate-limited attempt not counted)", got)
	}
}

// 预算耗尽：直接拒绝，不发请求。
func TestQuakeBudgetExhausted(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte(`{"code":0,"data":[]}`))
	}))
	defer srv.Close()
	q, store := newTestQuake(t, srv.URL)
	store.SetMetaInt(q.budgetKey(), 10)
	_, err := q.Fetch(context.Background())
	if err == nil || calls.Load() != 0 {
		t.Fatalf("expected budget refusal without request, err=%v calls=%d", err, calls.Load())
	}
}
