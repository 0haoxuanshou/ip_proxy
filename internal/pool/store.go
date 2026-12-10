package pool

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS nodes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  type TEXT NOT NULL,
  username TEXT NOT NULL DEFAULT '',
  password TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'unverified',
  source TEXT NOT NULL DEFAULT 'manual',
  exit_ip TEXT NOT NULL DEFAULT '',
  latency_ms INTEGER NOT NULL DEFAULT 0,
  transparent INTEGER NOT NULL DEFAULT 0,
  success_count INTEGER NOT NULL DEFAULT 0,
  fail_count INTEGER NOT NULL DEFAULT 0,
  runtime_fails INTEGER NOT NULL DEFAULT 0,
  last_runtime_fail_at INTEGER NOT NULL DEFAULT 0,
  last_check_at INTEGER NOT NULL DEFAULT 0,
  next_check_at INTEGER NOT NULL DEFAULT 0,
  unavailable_since INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_uniq ON nodes(ip,port,type);
CREATE INDEX IF NOT EXISTS idx_nodes_state_next ON nodes(state,next_check_at);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
`

const nodeCols = `id,ip,port,type,username,password,state,source,exit_ip,latency_ms,transparent,anonymity,
	country,province,city,
	success_count,fail_count,runtime_fails,last_runtime_fail_at,last_check_at,last_available_at,next_check_at,
	unavailable_since,created_at,updated_at`

type Store struct {
	db *sql.DB

	mu           sync.RWMutex
	availCache   []*Node
	availCacheAt time.Time
}

func NewStore(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite 单写者，避免锁竞争
	// 库内含 Quake token 等敏感配置，收紧权限
	os.Chmod(path, 0o600)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if _, err := db.Exec(taskSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate tasks: %w", err)
	}
	if _, err := db.Exec(proxyLogSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate proxy_logs: %w", err)
	}
	// 增量迁移：新列（已存在则忽略 duplicate column 错误）
	db.Exec(`ALTER TABLE nodes ADD COLUMN anonymity TEXT NOT NULL DEFAULT ''`)
	db.Exec(`ALTER TABLE nodes ADD COLUMN country TEXT NOT NULL DEFAULT ''`)
	db.Exec(`ALTER TABLE nodes ADD COLUMN province TEXT NOT NULL DEFAULT ''`)
	db.Exec(`ALTER TABLE nodes ADD COLUMN city TEXT NOT NULL DEFAULT ''`)
	db.Exec(`ALTER TABLE nodes ADD COLUMN last_available_at INTEGER NOT NULL DEFAULT 0`)
	// 存量回填：当前可用节点的最近验证即最近可用；不可用节点历史不可考，留0显示"-"
	db.Exec(`UPDATE nodes SET last_available_at=last_check_at WHERE state='available' AND last_available_at=0 AND last_check_at>0`)
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) invalidateCache() {
	s.mu.Lock()
	s.availCacheAt = time.Time{}
	s.mu.Unlock()
}

func scanNode(row interface{ Scan(...any) error }) (*Node, error) {
	n := &Node{}
	var transparent int
	err := row.Scan(&n.ID, &n.IP, &n.Port, &n.Type, &n.Username, &n.Password, &n.State, &n.Source,
		&n.ExitIP, &n.LatencyMS, &transparent, &n.Anonymity, &n.Country, &n.Province, &n.City,
		&n.SuccessCount, &n.FailCount, &n.RuntimeFails,
		&n.LastRuntimeFailAt, &n.LastCheckAt, &n.LastAvailableAt, &n.NextCheckAt, &n.UnavailableSince, &n.CreatedAt, &n.UpdatedAt)
	if err != nil {
		return nil, err
	}
	n.Transparent = transparent != 0
	return n, nil
}

// UpsertResult 汇总一次导入。
type UpsertResult struct {
	Added            int `json:"added"`
	Updated          int `json:"updated"`
	SkippedUnavailable int `json:"skipped_unavailable"` // 保留期内去重黑名单命中
	Invalid          int `json:"invalid"`
}

// UpsertNodes 批量入库。已存在的节点不重置状态；
// unavailable 节点在保留期内直接跳过（去重黑名单）。
func (s *Store) UpsertNodes(raws []RawNode) (UpsertResult, error) {
	var res UpsertResult
	now := time.Now().Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return res, err
	}
	defer tx.Rollback()

	for _, r := range raws {
		// 归一化去重键：去空白、统一小写，避免 "1.2.3.4 :1080"/"SOCKS5" 绕过去重
		r.IP = strings.ToLower(strings.TrimSpace(r.IP))
		r.Type = strings.ToLower(strings.TrimSpace(r.Type))
		if r.IP == "" || r.Port <= 0 || r.Port > 65535 || !ValidType(r.Type) {
			res.Invalid++
			continue
		}
		if r.Source == "" {
			r.Source = "manual"
		}
		var id int64
		var state string
		err := tx.QueryRow(`SELECT id,state FROM nodes WHERE ip=? AND port=? AND type=?`, r.IP, r.Port, r.Type).Scan(&id, &state)
		switch {
		case err == sql.ErrNoRows:
			_, err = tx.Exec(`INSERT INTO nodes(ip,port,type,username,password,state,source,country,province,city,created_at,updated_at,next_check_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0)`,
				r.IP, r.Port, r.Type, r.Username, r.Password, StateUnverified, r.Source, r.Country, r.Province, r.City, now, now)
			if err != nil {
				return res, err
			}
			res.Added++
		case err != nil:
			return res, err
		default:
			if state == StateUnavailable {
				res.SkippedUnavailable++
				continue
			}
			// 已存在且非不可用：仅刷新来源与时间戳，保留状态与凭据；地区标签只补空不覆盖
			_, err = tx.Exec(`UPDATE nodes SET source=?, updated_at=?,
				country=CASE WHEN country='' THEN ? ELSE country END,
				province=CASE WHEN province='' THEN ? ELSE province END,
				city=CASE WHEN city='' THEN ? ELSE city END
				WHERE id=?`, r.Source, now, r.Country, r.Province, r.City, id)
			if err != nil {
				return res, err
			}
			res.Updated++
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	s.invalidateCache()
	return res, nil
}

func (s *Store) Get(id int64) (*Node, error) {
	row := s.db.QueryRow(`SELECT `+nodeCols+` FROM nodes WHERE id=?`, id)
	n, err := scanNode(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return n, err
}

func (s *Store) Delete(id int64) error {
	_, err := s.db.Exec(`DELETE FROM nodes WHERE id=?`, id)
	s.invalidateCache()
	return err
}

// Available 返回可用节点快照（2s 缓存，状态变更即时失效）。
func (s *Store) Available() ([]*Node, error) {
	s.mu.RLock()
	if time.Since(s.availCacheAt) < 2*time.Second && s.availCache != nil {
		c := s.availCache
		s.mu.RUnlock()
		return c, nil
	}
	s.mu.RUnlock()

	nodes, err := s.queryNodes(`SELECT `+nodeCols+` FROM nodes WHERE state=? ORDER BY id`, StateAvailable)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.availCache = nodes
	s.availCacheAt = time.Now()
	s.mu.Unlock()
	return nodes, nil
}

func (s *Store) queryNodes(q string, args ...any) ([]*Node, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DueForCheckState 取出指定状态到期待验证节点（next_check_at=0 的插队节点排最前）。
func (s *Store) DueForCheckState(now, limit int64, state string) ([]*Node, error) {
	return s.queryNodes(`SELECT `+nodeCols+` FROM nodes WHERE state=? AND next_check_at<=? ORDER BY next_check_at ASC, id ASC LIMIT ?`, state, now, limit)
}

// AllByState 取出指定状态全部节点（复活探测全量扫描用，不受到期时间过滤）。
func (s *Store) AllByState(state string) ([]*Node, error) {
	return s.queryNodes(`SELECT `+nodeCols+` FROM nodes WHERE state=? ORDER BY id`, state)
}

// CountDue 指定状态到期节点数（调度器判断是否值得提交任务，避免空任务刷屏）。
func (s *Store) CountDue(now int64, state string) int {
	var c int
	s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE state=? AND next_check_at<=?`, state, now).Scan(&c)
	return c
}

// DueStats 轮询心跳：当前到期节点数 + 未来最早到期时间（0=无未来到期）。
func (s *Store) DueStats(now int64) (dueNow int, nextDue int64) {
	s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE next_check_at<=?`, now).Scan(&dueNow)
	var min sql.NullInt64
	s.db.QueryRow(`SELECT MIN(next_check_at) FROM nodes WHERE next_check_at>?`, now).Scan(&min)
	if min.Valid {
		nextDue = min.Int64
	}
	return dueNow, nextDue
}

func (s *Store) SetNextCheck(id, ts int64) error {
	_, err := s.db.Exec(`UPDATE nodes SET next_check_at=? WHERE id=?`, ts, id)
	return err
}

// MarkCheckResult 应用一次验证结果并驱动状态机。
func (s *Store) MarkCheckResult(id int64, res CheckResult, availRecheck, unavailRecheck time.Duration) error {
	now := time.Now().Unix()
	n, err := s.Get(id)
	if err != nil || n == nil {
		return err
	}
	var next int64
	if res.OK {
		next = now + int64(availRecheck.Seconds())
		// 出口 IP 归属地（验证回显附带）是权威来源，非空则覆盖初始标签
		_, err = s.db.Exec(`UPDATE nodes SET state=?, exit_ip=?, latency_ms=?, transparent=?, anonymity=?,
			country=CASE WHEN ?='' THEN country ELSE ? END,
			province=CASE WHEN ?='' THEN province ELSE ? END,
			city=CASE WHEN ?='' THEN city ELSE ? END,
			success_count=success_count+1, runtime_fails=0, unavailable_since=0,
			last_check_at=?, last_available_at=?, next_check_at=?, updated_at=? WHERE id=?`,
			StateAvailable, res.ExitIP, res.LatencyMS, b2i(res.Anonymity == AnonTransparent), res.Anonymity,
			res.Country, res.Country, res.Province, res.Province, res.City, res.City,
			now, now, next, now, id)
	} else {
		next = now + int64(unavailRecheck.Seconds())
		since := now
		if n.State == StateUnavailable && n.UnavailableSince > 0 {
			since = n.UnavailableSince // 保留期从首次判死起算，复活探测不续期
		}
		// 失败也落匿名度标签（如透明被拒），保留死因可见；无标签的失败不覆盖旧标签
		_, err = s.db.Exec(`UPDATE nodes SET state=?, fail_count=fail_count+1,
			anonymity=CASE WHEN ?='' THEN anonymity ELSE ? END,
			transparent=CASE WHEN ?='' THEN transparent ELSE ? END,
			unavailable_since=?, last_check_at=?, next_check_at=?, updated_at=? WHERE id=?`,
			StateUnavailable, res.Anonymity, res.Anonymity, res.Anonymity, b2i(res.Anonymity == AnonTransparent),
			since, now, next, now, id)
	}
	s.invalidateCache()
	return err
}

// BumpRuntimeFail 记录代理转发运行时失败；窗口内达到阈值则插队复核。
// 返回 true 表示已触发立即复核。
func (s *Store) BumpRuntimeFail(id int64, threshold int, window time.Duration) (bool, error) {
	now := time.Now().Unix()
	n, err := s.Get(id)
	if err != nil || n == nil {
		return false, err
	}
	fails := n.RuntimeFails
	if now-n.LastRuntimeFailAt > int64(window.Seconds()) {
		fails = 0
	}
	fails++
	triggered := fails >= int64(threshold)
	if triggered {
		_, err = s.db.Exec(`UPDATE nodes SET runtime_fails=0, last_runtime_fail_at=?, next_check_at=0 WHERE id=?`, now, id)
	} else {
		_, err = s.db.Exec(`UPDATE nodes SET runtime_fails=?, last_runtime_fail_at=? WHERE id=?`, fails, now, id)
	}
	return triggered, err
}

// PurgeUnavailable 物理删除超过保留期的不可用节点。
func (s *Store) PurgeUnavailable(now int64, retention time.Duration) (int64, error) {
	cutoff := now - int64(retention.Seconds())
	r, err := s.db.Exec(`DELETE FROM nodes WHERE state=? AND unavailable_since>0 AND unavailable_since<?`, StateUnavailable, cutoff)
	if err != nil {
		return 0, err
	}
	s.invalidateCache()
	return r.RowsAffected()
}

type ListFilter struct {
	State   string
	Type    string
	Source  string
	Country string
	Q       string
	Limit   int
	Offset  int
}

func (s *Store) List(f ListFilter) ([]*Node, int, error) {
	where := []string{"1=1"}
	var args []any
	if f.State != "" {
		where = append(where, "state=?")
		args = append(args, f.State)
	}
	if f.Type != "" {
		where = append(where, "type=?")
		args = append(args, f.Type)
	}
	if f.Source != "" {
		where = append(where, "source=?")
		args = append(args, f.Source)
	}
	if f.Country != "" {
		where = append(where, "country=?")
		args = append(args, f.Country)
	}
	if f.Q != "" {
		where = append(where, "(ip LIKE ? OR exit_ip LIKE ?)")
		args = append(args, "%"+f.Q+"%", "%"+f.Q+"%")
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	// 可用节点排前，其次未验证，最后不可用；同状态内延迟低者优先（无延迟数据的排后），再按最近更新
	q := `SELECT ` + nodeCols + ` FROM nodes WHERE ` + w +
		` ORDER BY CASE state WHEN 'available' THEN 0 WHEN 'unverified' THEN 1 ELSE 2 END,
		CASE WHEN latency_ms > 0 THEN latency_ms ELSE 9223372036854775807 END ASC,
		updated_at DESC LIMIT ? OFFSET ?`
	nodes, err := s.queryNodes(q, append(args, f.Limit, f.Offset)...)
	return nodes, total, err
}

type Stats struct {
	ByState        map[string]int `json:"by_state"`
	AvailableTypes map[string]int `json:"available_types"`
	AvgLatencyMS   int64          `json:"avg_latency_ms"`
	Total          int            `json:"total"`
}

func (s *Store) Stats() (*Stats, error) {
	st := &Stats{ByState: map[string]int{}, AvailableTypes: map[string]int{}}
	rows, err := s.db.Query(`SELECT state, COUNT(*) FROM nodes GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var state string
		var c int
		if err := rows.Scan(&state, &c); err != nil {
			return nil, err
		}
		st.ByState[state] = c
		st.Total += c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows2, err := s.db.Query(`SELECT type, COUNT(*) FROM nodes WHERE state=? GROUP BY type`, StateAvailable)
	if err != nil {
		return nil, err
	}
	defer rows2.Close()
	for rows2.Next() {
		var t string
		var c int
		if err := rows2.Scan(&t, &c); err != nil {
			return nil, err
		}
		st.AvailableTypes[t] = c
	}
	var avg sql.NullFloat64
	s.db.QueryRow(`SELECT AVG(latency_ms) FROM nodes WHERE state=? AND latency_ms>0`, StateAvailable).Scan(&avg)
	if avg.Valid {
		st.AvgLatencyMS = int64(avg.Float64)
	}
	return st, nil
}

// Countries 已有地区标签的国家去重列表（UI 筛选用）。
func (s *Store) Countries() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT country FROM nodes WHERE country!='' ORDER BY country`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- meta 键值（Quake 积分预算、拉取记录等） ----

func (s *Store) GetMeta(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM meta WHERE k=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (s *Store) SetMeta(key, val string) error {
	_, err := s.db.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, key, val)
	return err
}

func (s *Store) GetMetaInt(key string) (int, error) {
	v, err := s.GetMeta(key)
	if err != nil || v == "" {
		return 0, err
	}
	var n int
	_, err = fmt.Sscanf(v, "%d", &n)
	return n, err
}

func (s *Store) SetMetaInt(key string, val int) error {
	return s.SetMeta(key, fmt.Sprintf("%d", val))
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
