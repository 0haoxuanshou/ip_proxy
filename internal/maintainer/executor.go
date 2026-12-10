package maintainer

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"ipproxy/internal/pool"
)

// Executor 单 worker 任务执行器：所有任务（拉取/验证轮/单节点复核）
// 登记入库 → FIFO 排队 → 串行执行 → 执行数据落库。页面可查全过程。
type Executor struct {
	store *pool.Store
	log   *slog.Logger
	queue chan *taskJob

	mu      sync.Mutex
	current *pool.Task
}

type taskJob struct {
	id      int64
	typ     string
	trigger string
	detail  string
	run     func(context.Context) (any, error)
}

func NewExecutor(store *pool.Store, log *slog.Logger) *Executor {
	// 恢复必须在构造期同步完成（先于任何 Submit），否则会误杀新排队任务
	if n, err := store.RecoverStaleTasks(); err != nil {
		log.Error("recover stale tasks", "err", err)
	} else if n > 0 {
		log.Info("marked stale tasks failed (previous restart)", "count", n)
	}
	return &Executor{store: store, log: log, queue: make(chan *taskJob, 256)}
}

// Submit 登记并提交任务。dedup=true 时同类型同明细已有排队/执行中任务则跳过（返回0）。
// 返回任务ID；队列满时任务直接记失败。
func (e *Executor) Submit(typ, trigger, detail string, dedup bool, run func(context.Context) (any, error)) (int64, error) {
	if dedup && e.store.HasActive(typ, detail) {
		return 0, nil
	}
	id, err := e.store.CreateTask(typ, trigger, detail)
	if err != nil {
		return 0, err
	}
	select {
	case e.queue <- &taskJob{id: id, typ: typ, trigger: trigger, detail: detail, run: run}:
		return id, nil
	default:
		e.store.FinishTask(id, false, "", "task queue full")
		return id, fmt.Errorf("task queue full")
	}
}

// Run 单 worker 消费循环——串行执行的唯一保证点。
func (e *Executor) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-e.queue:
			e.execute(ctx, job)
		}
	}
}

func (e *Executor) execute(ctx context.Context, job *taskJob) {
	if err := e.store.StartTask(job.id); err != nil {
		e.log.Error("start task", "id", job.id, "err", err)
	}
	e.mu.Lock()
	e.current = &pool.Task{ID: job.id, Type: job.typ, Trigger: job.trigger, Detail: job.detail,
		Status: pool.TaskRunning, StartedAt: time.Now().Unix()}
	e.mu.Unlock()

	start := time.Now()
	result, err := job.run(ctx)

	resultJSON := ""
	if result != nil {
		if b, e2 := json.Marshal(result); e2 == nil {
			resultJSON = string(b)
		}
	}
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	if e2 := e.store.FinishTask(job.id, err == nil, resultJSON, errMsg); e2 != nil {
		e.log.Error("finish task", "id", job.id, "err", e2)
	}
	e.mu.Lock()
	e.current = nil
	e.mu.Unlock()
	e.log.Info("task done", "id", job.id, "type", job.typ, "trigger", job.trigger,
		"ok", err == nil, "elapsed", time.Since(start).Round(time.Millisecond).String(), "result", resultJSON)
}

// Status 供 Admin 展示：排队数 + 当前执行中任务。
func (e *Executor) Status() map[string]any {
	e.mu.Lock()
	cur := e.current
	e.mu.Unlock()
	m := map[string]any{"queued": e.store.QueueCount()}
	if cur != nil {
		m["running"] = cur
	}
	return m
}
