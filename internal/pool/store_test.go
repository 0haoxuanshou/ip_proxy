package pool

import (
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := NewStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// 同批次内重复行 + 跨批次重复导入：只入库一次，状态不被重置。
func TestUpsertDedupWithinAndAcrossBatches(t *testing.T) {
	s := newTestStore(t)
	raw := RawNode{IP: "1.2.3.4", Port: 1080, Type: "socks5", Source: "manual"}

	res, err := s.UpsertNodes([]RawNode{raw, raw})
	if err != nil {
		t.Fatal(err)
	}
	if res.Added != 1 || res.Updated != 1 {
		t.Fatalf("within-batch dedup: got added=%d updated=%d, want 1/1", res.Added, res.Updated)
	}

	// 验证通过转 available
	nodes, _, _ := s.List(ListFilter{})
	id := nodes[0].ID
	if err := s.MarkCheckResult(id, CheckResult{OK: true, LatencyMS: 100, ExitIP: "9.9.9.9"}, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}

	// 再次导入同一节点：不得重置回 unverified
	res, err = s.UpsertNodes([]RawNode{raw})
	if err != nil {
		t.Fatal(err)
	}
	if res.Added != 0 || res.Updated != 1 {
		t.Fatalf("cross-batch dedup: got added=%d updated=%d, want 0/1", res.Added, res.Updated)
	}
	n, _ := s.Get(id)
	if n.State != StateAvailable || n.ExitIP != "9.9.9.9" {
		t.Fatalf("state reset by reimport: state=%s exit=%s", n.State, n.ExitIP)
	}
}

// 归一化：大小写/空白变体必须命中同一去重键。
func TestUpsertDedupNormalization(t *testing.T) {
	s := newTestStore(t)
	res, err := s.UpsertNodes([]RawNode{
		{IP: "1.2.3.4", Port: 1080, Type: "socks5"},
		{IP: " 1.2.3.4 ", Port: 1080, Type: "SOCKS5"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Added != 1 || res.Updated != 1 {
		t.Fatalf("normalization dedup: got added=%d updated=%d, want 1/1", res.Added, res.Updated)
	}
}

// unavailable 节点在保留期内是去重黑名单：跳过、不重置、不新增。
func TestUpsertSkipsUnavailableBlacklist(t *testing.T) {
	s := newTestStore(t)
	raw := RawNode{IP: "5.6.7.8", Port: 8080, Type: "http"}
	s.UpsertNodes([]RawNode{raw})
	nodes, _, _ := s.List(ListFilter{})
	id := nodes[0].ID
	if err := s.MarkCheckResult(id, CheckResult{OK: false}, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}

	res, err := s.UpsertNodes([]RawNode{raw})
	if err != nil {
		t.Fatal(err)
	}
	if res.Added != 0 || res.Updated != 0 || res.SkippedUnavailable != 1 {
		t.Fatalf("blacklist: got added=%d updated=%d skipped=%d, want 0/0/1", res.Added, res.Updated, res.SkippedUnavailable)
	}
	n, _ := s.Get(id)
	if n.State != StateUnavailable {
		t.Fatalf("blacklist node state changed: %s", n.State)
	}

	// 保留期（5小时）到期 purge 后，再导入按新节点走验证
	if _, err := s.db.Exec(`UPDATE nodes SET unavailable_since=? WHERE id=?`, time.Now().Add(-6*time.Hour).Unix(), id); err != nil {
		t.Fatal(err)
	}
	purged, err := s.PurgeUnavailable(time.Now().Unix(), 5*time.Hour)
	if err != nil || purged != 1 {
		t.Fatalf("purge: purged=%d err=%v", purged, err)
	}
	res, _ = s.UpsertNodes([]RawNode{raw})
	if res.Added != 1 {
		t.Fatalf("reimport after purge: added=%d, want 1", res.Added)
	}
}

// 同 ip:port 不同协议类型是不同节点（去重键含 type）。
func TestUpsertDifferentTypeIsDifferentNode(t *testing.T) {
	s := newTestStore(t)
	res, _ := s.UpsertNodes([]RawNode{
		{IP: "1.2.3.4", Port: 1080, Type: "socks5"},
		{IP: "1.2.3.4", Port: 1080, Type: "http"},
	})
	if res.Added != 2 {
		t.Fatalf("different type: added=%d, want 2", res.Added)
	}
}

// 列表排序：可用 → 未验证 → 不可用；同状态内延迟低者优先。
func TestListOrdersAvailableFirstThenLatency(t *testing.T) {
	s := newTestStore(t)
	s.UpsertNodes([]RawNode{
		{IP: "1.1.1.1", Port: 1, Type: "http"},
		{IP: "2.2.2.2", Port: 2, Type: "http"},
		{IP: "3.3.3.3", Port: 3, Type: "http"},
		{IP: "4.4.4.4", Port: 4, Type: "http"},
	})
	nodes, _, _ := s.List(ListFilter{})
	byIP := map[string]int64{}
	for _, n := range nodes {
		byIP[n.IP] = n.ID
	}
	// 1.1.1.1 判死、3.3.3.3 保持未验证；2.2.2.2(300ms) 与 4.4.4.4(50ms) 转可用
	s.MarkCheckResult(byIP["1.1.1.1"], CheckResult{OK: false}, time.Minute, time.Hour)
	s.MarkCheckResult(byIP["2.2.2.2"], CheckResult{OK: true, LatencyMS: 300}, time.Minute, time.Hour)
	s.MarkCheckResult(byIP["4.4.4.4"], CheckResult{OK: true, LatencyMS: 50}, time.Minute, time.Hour)

	nodes, _, _ = s.List(ListFilter{})
	want := []string{"4.4.4.4", "2.2.2.2", "3.3.3.3", "1.1.1.1"}
	for i, w := range want {
		if nodes[i].IP != w {
			t.Fatalf("order[%d]=%s, want %s (available first, low latency first)", i, nodes[i].IP, w)
		}
	}
}

// 匿名度标签落库与 transparent 派生。
func TestMarkCheckResultAnonymity(t *testing.T) {
	s := newTestStore(t)
	s.UpsertNodes([]RawNode{{IP: "1.2.3.4", Port: 1080, Type: "socks5"}})
	nodes, _, _ := s.List(ListFilter{})
	id := nodes[0].ID

	s.MarkCheckResult(id, CheckResult{OK: true, Anonymity: AnonElite}, time.Minute, time.Hour)
	n, _ := s.Get(id)
	if n.Anonymity != AnonElite || n.Transparent {
		t.Fatalf("elite: anonymity=%s transparent=%v", n.Anonymity, n.Transparent)
	}

	s.MarkCheckResult(id, CheckResult{OK: true, Anonymity: AnonTransparent}, time.Minute, time.Hour)
	n, _ = s.Get(id)
	if n.Anonymity != AnonTransparent || !n.Transparent {
		t.Fatalf("transparent: anonymity=%s transparent=%v", n.Anonymity, n.Transparent)
	}
}

// 地区标签：RegionLabel 展示规则 + 验证覆盖 + 导入只补空 + 国家筛选。
func TestRegionTags(t *testing.T) {
	// 展示规则
	cases := []struct {
		n    Node
		want string
	}{
		{Node{Country: "中国", Province: "浙江", City: "杭州"}, "中国·浙江·杭州"},
		{Node{Country: "中国", Province: "香港", City: "香港"}, "中国·香港"},
		{Node{Country: "中国", Province: "北京", City: "北京"}, "中国·北京"},
		{Node{Country: "美国", Province: "加利福尼亚", City: "洛杉矶"}, "美国"},
		{Node{}, ""},
	}
	for _, c := range cases {
		if got := c.n.RegionLabel(); got != c.want {
			t.Errorf("RegionLabel(%+v) = %q, want %q", c.n, got, c.want)
		}
	}

	s := newTestStore(t)
	// Quake 初始标签入库
	s.UpsertNodes([]RawNode{{IP: "1.2.3.4", Port: 1080, Type: "socks5", Source: "quake", Country: "中国", Province: "广东", City: "深圳"}})
	nodes, _, _ := s.List(ListFilter{})
	id := nodes[0].ID
	n, _ := s.Get(id)
	if n.RegionLabel() != "中国·广东·深圳" {
		t.Fatalf("initial geo: %q", n.RegionLabel())
	}

	// 重复导入不同地区：只补空不覆盖
	s.UpsertNodes([]RawNode{{IP: "1.2.3.4", Port: 1080, Type: "socks5", Country: "美国"}})
	n, _ = s.Get(id)
	if n.Country != "中国" {
		t.Fatalf("reimport overwrote geo: %s", n.Country)
	}

	// 验证通过：出口 IP 归属地覆盖初始标签（NAT 代理场景）
	s.MarkCheckResult(id, CheckResult{OK: true, ExitIP: "9.9.9.9", Country: "中国", Province: "浙江", City: "杭州"}, time.Minute, time.Hour)
	n, _ = s.Get(id)
	if n.RegionLabel() != "中国·浙江·杭州" {
		t.Fatalf("check geo overwrite: %q", n.RegionLabel())
	}

	// 验证无归属地（httpbin 兜底）：保留已有标签
	s.MarkCheckResult(id, CheckResult{OK: true}, time.Minute, time.Hour)
	n, _ = s.Get(id)
	if n.Country != "中国" || n.City != "杭州" {
		t.Fatalf("empty geo overwrote: %+v", n)
	}

	// 国家筛选
	s.UpsertNodes([]RawNode{{IP: "5.6.7.8", Port: 1080, Type: "socks5", Country: "美国"}})
	cn, total, _ := s.List(ListFilter{Country: "中国"})
	if total != 1 || cn[0].ID != id {
		t.Fatalf("country filter: total=%d", total)
	}
	countries, _ := s.Countries()
	if len(countries) != 2 {
		t.Fatalf("countries: %v", countries)
	}
}

// 最近可用时间：验证通过才更新，失败保留上次值。
func TestLastAvailableAt(t *testing.T) {
	s := newTestStore(t)
	s.UpsertNodes([]RawNode{{IP: "1.2.3.4", Port: 1080, Type: "socks5"}})
	nodes, _, _ := s.List(ListFilter{})
	id := nodes[0].ID

	n, _ := s.Get(id)
	if n.LastAvailableAt != 0 {
		t.Fatalf("new node last_available_at=%d, want 0", n.LastAvailableAt)
	}
	s.MarkCheckResult(id, CheckResult{OK: true}, time.Minute, time.Hour)
	n, _ = s.Get(id)
	first := n.LastAvailableAt
	if first == 0 || first != n.LastCheckAt {
		t.Fatalf("ok should set last_available_at=last_check_at: %d vs %d", first, n.LastCheckAt)
	}

	time.Sleep(1100 * time.Millisecond)
	s.MarkCheckResult(id, CheckResult{OK: false}, time.Minute, time.Hour)
	n, _ = s.Get(id)
	if n.LastAvailableAt != first {
		t.Fatalf("fail must not change last_available_at: %d -> %d", first, n.LastAvailableAt)
	}
	if n.LastCheckAt <= first {
		t.Fatal("last_check_at should advance on fail")
	}

	s.MarkCheckResult(id, CheckResult{OK: true}, time.Minute, time.Hour)
	n, _ = s.Get(id)
	if n.LastAvailableAt <= first {
		t.Fatalf("second ok should advance last_available_at: %d", n.LastAvailableAt)
	}
}

// 透明被拒：不可用 + 保留透明标签（死因可见）；无标签失败不覆盖旧标签。
func TestTransparentRejectedKeepsTag(t *testing.T) {
	s := newTestStore(t)
	s.UpsertNodes([]RawNode{{IP: "1.2.3.4", Port: 1080, Type: "socks5"}})
	nodes, _, _ := s.List(ListFilter{})
	id := nodes[0].ID

	s.MarkCheckResult(id, CheckResult{OK: false, Anonymity: AnonTransparent, Reason: "transparent"}, time.Minute, time.Hour)
	n, _ := s.Get(id)
	if n.State != StateUnavailable || n.Anonymity != AnonTransparent || !n.Transparent {
		t.Fatalf("rejected transparent: state=%s anonymity=%s transparent=%v", n.State, n.Anonymity, n.Transparent)
	}
	// 普通失败（无标签）不覆盖
	s.MarkCheckResult(id, CheckResult{OK: false, Reason: "dial timeout"}, time.Minute, time.Hour)
	n, _ = s.Get(id)
	if n.Anonymity != AnonTransparent {
		t.Fatalf("plain fail overwrote tag: %s", n.Anonymity)
	}
}

// 代理日志：写入/筛选/分页/裁剪。
func TestProxyLogs(t *testing.T) {
	s := newTestStore(t)
	for i := 1; i <= 5; i++ {
		e := ProxyLog{Client: "127.0.0.1:5000", Entry: "http", Method: "CONNECT", Target: "a.com:443",
			NodeID: int64(i), NodeAddr: "1.1.1.1:1080", OK: i%2 == 1, Bytes: 100, LatencyMS: 10, Attempts: 1}
		if !e.OK {
			e.Err = "dial failed"
		}
		if err := s.InsertProxyLog(e); err != nil {
			t.Fatal(err)
		}
	}
	all, total, err := s.ListProxyLogs(ProxyLogFilter{Limit: 10})
	if err != nil || total != 5 || len(all) != 5 || all[0].ID != 5 {
		t.Fatalf("list: total=%d len=%d first=%d err=%v", total, len(all), all[0].ID, err)
	}
	okLogs, okTotal, _ := s.ListProxyLogs(ProxyLogFilter{Result: "ok"})
	if okTotal != 3 || len(okLogs) != 3 {
		t.Fatalf("ok filter: %d", okTotal)
	}
	failLogs, failTotal, _ := s.ListProxyLogs(ProxyLogFilter{Result: "fail"})
	if failTotal != 2 || failLogs[0].Err != "dial failed" {
		t.Fatalf("fail filter: %d", failTotal)
	}
	_, qTotal, _ := s.ListProxyLogs(ProxyLogFilter{Q: "a.com"})
	if qTotal != 5 {
		t.Fatalf("q filter: %d", qTotal)
	}
	_, socksTotal, _ := s.ListProxyLogs(ProxyLogFilter{Entry: "socks"})
	if socksTotal != 0 {
		t.Fatalf("entry filter: %d", socksTotal)
	}
	page, _, _ := s.ListProxyLogs(ProxyLogFilter{Limit: 2, Offset: 2})
	if len(page) != 2 || page[0].ID != 3 {
		t.Fatalf("pagination: len=%d first=%d", len(page), page[0].ID)
	}
	// 裁剪保留2000（每100条触发一次，插到 id=2100 触发点）
	for i := 0; i < 2095; i++ {
		s.InsertProxyLog(ProxyLog{Entry: "http", Target: "x"})
	}
	_, capped, _ := s.ListProxyLogs(ProxyLogFilter{Limit: 1})
	if capped != 2000 {
		t.Fatalf("prune: total=%d, want 2000", capped)
	}
}

// 非法行计数，不入库。
func TestUpsertInvalidRows(t *testing.T) {
	s := newTestStore(t)
	res, _ := s.UpsertNodes([]RawNode{
		{IP: "", Port: 1080, Type: "socks5"},
		{IP: "1.2.3.4", Port: 0, Type: "socks5"},
		{IP: "1.2.3.4", Port: 70000, Type: "socks5"},
		{IP: "1.2.3.4", Port: 1080, Type: "ftp"},
	})
	if res.Invalid != 4 || res.Added != 0 {
		t.Fatalf("invalid rows: invalid=%d added=%d, want 4/0", res.Invalid, res.Added)
	}
}
