package pool

import (
	"strings"
	"time"
)

const proxyLogSchema = `
CREATE TABLE IF NOT EXISTS proxy_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  client TEXT NOT NULL DEFAULT '',
  entry TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  node_id INTEGER NOT NULL DEFAULT 0,
  node_addr TEXT NOT NULL DEFAULT '',
  status INTEGER NOT NULL DEFAULT 0,
  ok INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0,
  err TEXT NOT NULL DEFAULT ''
);
`

// ProxyLog 一条代理转发记录（请求/隧道级）。
type ProxyLog struct {
	ID        int64  `json:"id"`
	At        int64  `json:"at"`
	Client    string `json:"client"`
	Entry     string `json:"entry"` // http | socks
	Method    string `json:"method"`
	Target    string `json:"target"`
	NodeID    int64  `json:"node_id"`
	NodeAddr  string `json:"node_addr"`
	Status    int    `json:"status"` // HTTP 状态码（隧道/socks 为0）
	OK        bool   `json:"ok"`
	Bytes     int64  `json:"bytes"`
	LatencyMS int64  `json:"latency_ms"`
	Attempts  int    `json:"attempts"`
	Err       string `json:"err"`
}

const proxyLogKeep = 2000

// InsertProxyLog 写入一条转发日志；顺带裁剪保留最近2000条。
func (s *Store) InsertProxyLog(e ProxyLog) error {
	if e.At == 0 {
		e.At = time.Now().Unix()
	}
	r, err := s.db.Exec(`INSERT INTO proxy_logs(at,client,entry,method,target,node_id,node_addr,status,ok,bytes,latency_ms,attempts,err)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.At, e.Client, e.Entry, e.Method, e.Target, e.NodeID, e.NodeAddr, e.Status, b2i(e.OK), e.Bytes, e.LatencyMS, e.Attempts, e.Err)
	if err != nil {
		return err
	}
	if id, _ := r.LastInsertId(); id%100 == 0 {
		s.db.Exec(`DELETE FROM proxy_logs WHERE id NOT IN (SELECT id FROM proxy_logs ORDER BY id DESC LIMIT ?)`, proxyLogKeep)
	}
	return nil
}

type ProxyLogFilter struct {
	Result string // ok | fail | 空
	Entry  string // http | socks | 空
	Q      string // target/node_addr 模糊
	Limit  int
	Offset int
}

func (s *Store) ListProxyLogs(f ProxyLogFilter) ([]ProxyLog, int, error) {
	where := []string{"1=1"}
	var args []any
	if f.Result == "ok" {
		where = append(where, "ok=1")
	} else if f.Result == "fail" {
		where = append(where, "ok=0")
	}
	if f.Entry != "" {
		where = append(where, "entry=?")
		args = append(args, f.Entry)
	}
	if f.Q != "" {
		where = append(where, "(target LIKE ? OR node_addr LIKE ? OR client LIKE ?)")
		args = append(args, "%"+f.Q+"%", "%"+f.Q+"%", "%"+f.Q+"%")
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM proxy_logs WHERE ` + w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 20
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	rows, err := s.db.Query(`SELECT id,at,client,entry,method,target,node_id,node_addr,status,ok,bytes,latency_ms,attempts,err
		FROM proxy_logs WHERE `+w+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []ProxyLog
	for rows.Next() {
		var e ProxyLog
		var ok int
		if err := rows.Scan(&e.ID, &e.At, &e.Client, &e.Entry, &e.Method, &e.Target, &e.NodeID, &e.NodeAddr,
			&e.Status, &ok, &e.Bytes, &e.LatencyMS, &e.Attempts, &e.Err); err != nil {
			return nil, 0, err
		}
		e.OK = ok != 0
		out = append(out, e)
	}
	return out, total, rows.Err()
}
