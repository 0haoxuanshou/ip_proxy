package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// 池空→本机直连虚拟节点且可真实拨号；过滤无匹配但池非空→仍拒绝（不绕过地区限制）。
func TestEmptyPoolDirectFallback(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sel := NewSelector(store, &config.Config{}, &Metrics{})

	n, err := sel.Pick(Hint{}, nil)
	if err != nil || n.Type != pool.TypeDirect {
		t.Fatalf("empty pool should return direct node: n=%v err=%v", n, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	conn, err := DialUpstream(context.Background(), n, srv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("direct dial failed: %v", err)
	}
	conn.Close()

	// 有可用节点但过滤无匹配 → ErrNoNode，不得直连绕过
	store.UpsertNodes([]pool.RawNode{{IP: "1.2.3.4", Port: 1080, Type: "socks5"}})
	nodes, _, _ := store.List(pool.ListFilter{})
	store.MarkCheckResult(nodes[0].ID, pool.CheckResult{OK: true, Country: "中国"}, time.Minute, time.Hour)
	sel.SetPolicy(Policy{Strategy: "round_robin", Selection: config.SelectionFilter{Country: "美国"}})
	if _, err := sel.Pick(Hint{}, nil); err != ErrNoNode {
		t.Fatalf("filter mismatch with non-empty pool must ErrNoNode, got %v", err)
	}
}

// 选路延迟筛选：只选延迟≤阈值的节点；无延迟数据的排除。
func TestSelectionLatencyFilter(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mk := func(ip string, port int, latency int64) int64 {
		store.UpsertNodes([]pool.RawNode{{IP: ip, Port: port, Type: "socks5"}})
		nodes, _, _ := store.List(pool.ListFilter{Q: ip})
		id := nodes[0].ID
		store.MarkCheckResult(id, pool.CheckResult{OK: true, LatencyMS: latency}, time.Minute, time.Hour)
		return id
	}
	fast := mk("1.1.1.1", 1, 50)
	slow := mk("2.2.2.2", 2, 300)
	unknown := mk("3.3.3.3", 3, 0)

	sel := NewSelector(store, &config.Config{}, &Metrics{})
	sel.SetPolicy(Policy{Strategy: "round_robin", Selection: config.SelectionFilter{MaxLatencyMS: 100}})
	seen := map[int64]bool{}
	for i := 0; i < 6; i++ {
		n, err := sel.Pick(Hint{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		seen[n.ID] = true
	}
	if !seen[fast] || seen[slow] || seen[unknown] {
		t.Fatalf("latency filter seen: %v (want only %d)", seen, fast)
	}
	// 阈值放宽到300 → fast+slow
	sel.SetPolicy(Policy{Strategy: "round_robin", Selection: config.SelectionFilter{MaxLatencyMS: 300}})
	seen = map[int64]bool{}
	for i := 0; i < 8; i++ {
		n, _ := sel.Pick(Hint{}, nil)
		seen[n.ID] = true
	}
	if !seen[fast] || !seen[slow] || seen[unknown] {
		t.Fatalf("latency 300 seen: %v", seen)
	}
}

// 全局 sticky 策略：同客户端 TTL 内固定节点（rotate_every 不参与），区别于轮询。
func TestStickyStrategyPinsPerClient(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i := 1; i <= 3; i++ {
		store.UpsertNodes([]pool.RawNode{{IP: "10.0.0." + string(rune('0'+i)), Port: 1080, Type: "socks5"}})
		nodes, _, _ := store.List(pool.ListFilter{})
		for _, n := range nodes {
			if n.State == pool.StateUnverified {
				store.MarkCheckResult(n.ID, pool.CheckResult{OK: true, LatencyMS: 10}, time.Minute, time.Hour)
			}
		}
	}
	sel := NewSelector(store, &config.Config{}, &Metrics{})
	// rotate_every=2 若误参与粘性，6次选路内会换节点；粘性下应全程固定
	sel.SetPolicy(Policy{Strategy: "sticky", StickyTTL: time.Minute, RotateEvery: 2})
	first, err := sel.Pick(Hint{Client: "127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		n, err := sel.Pick(Hint{Client: "127.0.0.1"}, nil)
		if err != nil || n.ID != first.ID {
			t.Fatalf("sticky pin broken at pick %d: %v vs %d", i, n, first.ID)
		}
	}
	// 对照：round_robin 同样6次会轮到多个节点
	sel.SetPolicy(Policy{Strategy: "round_robin", RotateEvery: 1})
	seen := map[int64]bool{}
	for i := 0; i < 6; i++ {
		n, _ := sel.Pick(Hint{Client: "127.0.0.1"}, nil)
		seen[n.ID] = true
	}
	if len(seen) < 2 {
		t.Fatalf("round_robin should rotate: %v", seen)
	}
}

// 选路候选池过滤：国家/城市/匿名度；无匹配503；node钉死绕过过滤。
func TestSelectionFilter(t *testing.T) {
	store, err := pool.NewStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	mk := func(ip string, port int, country, city, anon string) int64 {
		if _, err := store.UpsertNodes([]pool.RawNode{{IP: ip, Port: port, Type: "socks5"}}); err != nil {
			t.Fatal(err)
		}
		nodes, _, _ := store.List(pool.ListFilter{Q: ip})
		id := nodes[0].ID
		if err := store.MarkCheckResult(id, pool.CheckResult{OK: true, Country: country, City: city, Anonymity: anon}, time.Minute, time.Hour); err != nil {
			t.Fatal(err)
		}
		return id
	}
	id1 := mk("1.1.1.1", 1, "中国", "杭州", "elite")
	id2 := mk("2.2.2.2", 2, "中国", "北京", "elite")
	id3 := mk("3.3.3.3", 3, "美国", "", "anonymous")
	id4 := mk("4.4.4.4", 4, "中国", "杭州", "anonymous")

	sel := NewSelector(store, &config.Config{}, &Metrics{})

	// 三条件全匹配 → 只选 id1
	sel.SetPolicy(Policy{Strategy: "round_robin", Selection: config.SelectionFilter{Country: "中国", City: "杭州", Anonymity: "elite"}})
	for i := 0; i < 5; i++ {
		n, err := sel.Pick(Hint{}, nil)
		if err != nil || n.ID != id1 {
			t.Fatalf("full filter: n=%v err=%v, want id%d", n, err, id1)
		}
	}

	// 仅国家 → 中国三个节点轮询
	sel.SetPolicy(Policy{Strategy: "round_robin", Selection: config.SelectionFilter{Country: "中国"}})
	seen := map[int64]bool{}
	for i := 0; i < 12; i++ {
		n, err := sel.Pick(Hint{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		seen[n.ID] = true
	}
	if seen[id3] || !seen[id1] || !seen[id2] || !seen[id4] {
		t.Fatalf("country filter seen: %v", seen)
	}

	// 无匹配 → ErrNoNode
	sel.SetPolicy(Policy{Strategy: "round_robin", Selection: config.SelectionFilter{Country: "美国", Anonymity: "elite"}})
	if _, err := sel.Pick(Hint{}, nil); err != ErrNoNode {
		t.Fatalf("no match should ErrNoNode, got %v", err)
	}

	// node 钉死绕过过滤（显式指定优先）
	n, err := sel.Pick(Hint{Mode: "node", NodeID: id3}, nil)
	if err != nil || n.ID != id3 {
		t.Fatalf("pin bypass: n=%v err=%v", n, err)
	}

	// 空过滤 → 全部可用节点
	sel.SetPolicy(Policy{Strategy: "round_robin"})
	seen = map[int64]bool{}
	for i := 0; i < 16; i++ {
		n, _ := sel.Pick(Hint{}, nil)
		seen[n.ID] = true
	}
	if len(seen) != 4 {
		t.Fatalf("empty filter should see all 4: %v", seen)
	}
}
