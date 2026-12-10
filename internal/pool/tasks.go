package pool

import (
	"time"
)

// 任务状态。
const (
	TaskQueued  = "queued"
	TaskRunning = "running"
	TaskSuccess = "success"
	TaskFailed  = "failed"
)

// 任务类型。
const (
	TaskFetchQuake    = "fetch_quake"
	TaskValidateRound = "validate_round"
	TaskValidateState = "validate_state"
	TaskCheckNode     = "check_node"
)

const taskSchema = `
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  trigger TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued',
  result TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  started_at INTEGER NOT NULL DEFAULT 0,
  finished_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status,id);
`

// Task 一次任务执行记录（拉取/验证轮/单节点复核等）。
type Task struct {
	ID         int64  `json:"id"`
	Type       string `json:"type"`
	Trigger    string `json:"trigger"` // auto | manual | feedback | import | fetch
	Detail     string `json:"detail"`  // 状态过滤 / 节点ID 等
	Status     string `json:"status"`
	Result     string `json:"result"` // JSON 执行数据
	Error      string `json:"error"`
	CreatedAt  int64  `json:"created_at"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
}

// CreateTask 登记排队任务；顺带裁剪历史（保留最近500条）。
func (s *Store) CreateTask(typ, trigger, detail string) (int64, error) {
	r, err := s.db.Exec(`INSERT INTO tasks(type,trigger,detail,status,created_at) VALUES(?,?,?,?,?)`,
		typ, trigger, detail, TaskQueued, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	id, _ := r.LastInsertId()
	if id%50 == 0 {
		s.db.Exec(`DELETE FROM tasks WHERE id NOT IN (SELECT id FROM tasks ORDER BY id DESC LIMIT 500)`)
	}
	return id, nil
}

func (s *Store) StartTask(id int64) error {
	_, err := s.db.Exec(`UPDATE tasks SET status=?, started_at=? WHERE id=?`, TaskRunning, time.Now().Unix(), id)
	return err
}

func (s *Store) FinishTask(id int64, ok bool, result, errMsg string) error {
	status := TaskSuccess
	if !ok {
		status = TaskFailed
	}
	_, err := s.db.Exec(`UPDATE tasks SET status=?, result=?, error=?, finished_at=? WHERE id=?`,
		status, result, errMsg, time.Now().Unix(), id)
	return err
}

func (s *Store) ListTasks(limit, offset int) ([]*Task, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM tasks`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(`SELECT id,type,trigger,detail,status,result,error,created_at,started_at,finished_at
		FROM tasks ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t := &Task{}
		if err := rows.Scan(&t.ID, &t.Type, &t.Trigger, &t.Detail, &t.Status, &t.Result, &t.Error,
			&t.CreatedAt, &t.StartedAt, &t.FinishedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// HasActive 同类型同明细是否已有排队/执行中任务（提交去重用）。
func (s *Store) HasActive(typ, detail string) bool {
	var c int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM tasks WHERE type=? AND detail=? AND status IN (?,?)`,
		typ, detail, TaskQueued, TaskRunning).Scan(&c)
	return err == nil && c > 0
}

func (s *Store) QueueCount() int {
	var c int
	s.db.QueryRow(`SELECT COUNT(*) FROM tasks WHERE status=?`, TaskQueued).Scan(&c)
	return c
}

// RecoverStaleTasks 启动时把上次进程遗留的 queued/running 任务标记失败（闭包无法恢复）。
func (s *Store) RecoverStaleTasks() (int64, error) {
	r, err := s.db.Exec(`UPDATE tasks SET status=?, error='interrupted by restart', finished_at=? WHERE status IN (?,?)`,
		TaskFailed, time.Now().Unix(), TaskQueued, TaskRunning)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}
