package maintainer

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
)

// Scheduler 产生任务：分频轮询验证 + 定时拉取 + 运行时反馈插队复核。
// 所有任务经 Executor 单 worker 排队串行执行，执行数据落库可查。
// 间隔/上限经 live 快照读取，页面修改下一轮即生效。
type Scheduler struct {
	live     *config.Live
	store    *pool.Store
	val      *Validator
	quake    *source.Quake
	exec     *Executor
	feedback <-chan int64
	log      *slog.Logger

	mu        sync.Mutex
	lastRound time.Time
	lastFetch time.Time
	lastInfo  string
}

func NewScheduler(live *config.Live, store *pool.Store, val *Validator, quake *source.Quake, exec *Executor, feedback <-chan int64, log *slog.Logger) *Scheduler {
	return &Scheduler{live: live, store: store, val: val, quake: quake, exec: exec, feedback: feedback, log: log}
}

// Status 供 Admin 展示。
func (s *Scheduler) Status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	dueNow, nextDue := s.store.DueStats(time.Now().Unix())
	m := map[string]any{
		"last_round": s.lastRound.Unix(),
		"last_fetch": s.lastFetch.Unix(),
		"last_info":  s.lastInfo,
		"tasks":      s.exec.Status(),
		"due_now":    dueNow,
		"next_due":   nextDue,
	}
	if s.quake != nil {
		m["quake_queries_today"] = s.quake.QueriesUsedToday()
		m["quake_budget"] = s.live.Get().Sources.Quake.MaxQueriesPerDay
	}
	return m
}

func (s *Scheduler) Run(ctx context.Context) {
	// 启动先跑一轮（新导入节点 next_check_at=0 会立即被验证）
	s.SubmitRound("auto")

	// 三个独立循环：轮询/拉取/反馈互不干扰。
	// 注意：不能合并在一个 select 里用 time.After —— 其他事件唤醒会重建定时器，
	// 导致轮询周期 > 唤醒间隔时轮询永不触发（历史 bug，已修复）。
	go s.roundLoop(ctx)
	go s.fetchLoop(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case id := <-s.feedback:
			s.SubmitCheckNode(id, "feedback", true)
		}
	}
}

// roundLoop 轮询循环：每轮重新读间隔 → 页面修改轮询周期即时生效。
func (s *Scheduler) roundLoop(ctx context.Context) {
	for {
		interval := s.live.Get().Maintainer.RoundInterval.Duration
		if interval <= 0 {
			interval = 60 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			s.SubmitRound("auto")
		}
	}
}

// fetchLoop 拉取调度：30s 检查一次到期，间隔/开关热更新友好。
func (s *Scheduler) fetchLoop(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	var nextFetch time.Time
	if q := s.live.Get().Sources.Quake; q.Enabled && q.Token != "" {
		nextFetch = time.Now().Add(5 * time.Second) // 启动后尽快首拉（受预算约束）
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			q := s.live.Get().Sources.Quake
			if !q.Enabled || q.Token == "" {
				nextFetch = time.Time{}
				continue
			}
			if nextFetch.IsZero() {
				nextFetch = time.Now().Add(q.FetchInterval.Duration)
			}
			if time.Now().After(nextFetch) {
				s.SubmitFetch("auto", true)
				nextFetch = time.Now().Add(q.FetchInterval.Duration)
			}
		}
	}
}

// ---- 任务提交入口（Admin/内部共用） ----

// SubmitRound 按节点状态拆分提交验证任务：未验证首检 / 可用复核 / 不可用复活探测。
// 每类独立任务独立记录执行数据；无到期节点的类别不产生空任务；同类已在排队/执行则跳过。
func (s *Scheduler) SubmitRound(trigger string) {
	now := time.Now().Unix()
	for _, state := range []string{pool.StateUnverified, pool.StateAvailable, pool.StateUnavailable} {
		if s.store.CountDue(now, state) == 0 {
			continue
		}
		state := state
		s.exec.Submit(pool.TaskValidateRound, trigger, state, true,
			func(ctx context.Context) (any, error) { return s.roundStateTask(ctx, state) })
	}
}

// SubmitValidate 提交指定状态验证任务（手动，state 空=全部）。
func (s *Scheduler) SubmitValidate(state, trigger string) (int64, error) {
	return s.exec.Submit(pool.TaskValidateState, trigger, state, false,
		func(ctx context.Context) (any, error) { return s.validateStateTask(ctx, state) })
}

// SubmitFetch 提交 Quake 拉取任务。
func (s *Scheduler) SubmitFetch(trigger string, dedup bool) (int64, error) {
	return s.exec.Submit(pool.TaskFetchQuake, trigger, "", dedup, s.fetchTask)
}

// SubmitCheckNode 提交单节点复核任务。
func (s *Scheduler) SubmitCheckNode(id int64, trigger string, dedup bool) (int64, error) {
	return s.exec.Submit(pool.TaskCheckNode, trigger, strconv.FormatInt(id, 10), dedup,
		func(ctx context.Context) (any, error) { return s.checkNodeTask(ctx, id) })
}

// ---- 任务体（由 Executor 串行调用） ----

// roundStateTask 单类别验证任务。
// 可用复核 / 不可用复活探测：全量检查该状态所有节点（用户要求，不按单节点到期时间过滤），
// 按 max_checks_per_round 分批执行防止单批过大；复活探测顺带清理超保留期节点。
// 到期时间只用于触发时机：任一节点到期即触发全量任务，扫完计时重置对齐，
// 之后每 available_recheck / unavailable_recheck 一次全量。
// 未验证首检：只验到期节点（新导入节点 next_check_at=0 立即到期）。
func (s *Scheduler) roundStateTask(ctx context.Context, state string) (any, error) {
	m := s.live.Get().Maintainer
	now := time.Now().Unix()

	result := map[string]any{"state": state, "checked": 0, "ok": 0, "fail": 0}

	if state == pool.StateAvailable || state == pool.StateUnavailable {
		if state == pool.StateUnavailable {
			purged, err := s.store.PurgeUnavailable(now, m.UnavailableRetention.Duration)
			if err != nil {
				return nil, fmt.Errorf("purge unavailable: %w", err)
			}
			result["purged"] = purged
		}
		all, err := s.store.AllByState(state)
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", state, err)
		}
		batch := m.MaxChecksPerRound
		if batch <= 0 {
			batch = 500
		}
		totalOK, totalFail := 0, 0
		for start := 0; start < len(all); start += batch {
			end := start + batch
			if end > len(all) {
				end = len(all)
			}
			ok, fail := s.val.RunBatch(ctx, all[start:end], m.Validator.Concurrency, m.AvailableRecheck.Duration, m.UnavailableRecheck.Duration)
			totalOK += ok
			totalFail += fail
		}
		result["checked"] = len(all)
		result["ok"] = totalOK
		result["fail"] = totalFail
	} else {
		due, err := s.store.DueForCheckState(now, int64(m.MaxChecksPerRound), state)
		if err != nil {
			return nil, fmt.Errorf("due for check: %w", err)
		}
		if len(due) > 0 {
			ok, fail := s.val.RunBatch(ctx, due, m.Validator.Concurrency, m.AvailableRecheck.Duration, m.UnavailableRecheck.Duration)
			result["checked"] = len(due)
			result["ok"] = ok
			result["fail"] = fail
		}
	}
	s.mu.Lock()
	s.lastRound = time.Now()
	s.mu.Unlock()
	s.setLastInfo(fmt.Sprintf("%s: checked %d, ok %d, fail %d", state, result["checked"], result["ok"], result["fail"]))
	return result, nil
}

// validateStateTask 手动验证：state 为空验全部（受单轮上限），否则只验指定状态。
func (s *Scheduler) validateStateTask(ctx context.Context, state string) (any, error) {
	m := s.live.Get().Maintainer
	nodes, _, err := s.store.List(pool.ListFilter{State: state, Limit: m.MaxChecksPerRound})
	if err != nil {
		return nil, err
	}
	ok, fail := s.val.RunBatch(ctx, nodes, m.Validator.Concurrency, m.AvailableRecheck.Duration, m.UnavailableRecheck.Duration)
	s.mu.Lock()
	s.lastRound = time.Now()
	s.mu.Unlock()
	s.setLastInfo(fmt.Sprintf("manual: checked %d, ok %d, fail %d", len(nodes), ok, fail))
	return map[string]any{"checked": len(nodes), "ok": ok, "fail": fail, "state": state}, nil
}

// checkNodeTask 单节点复核（运行时反馈/手动行内按钮）。
func (s *Scheduler) checkNodeTask(ctx context.Context, id int64) (any, error) {
	n, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	if n == nil {
		return nil, fmt.Errorf("node %d not found", id)
	}
	m := s.live.Get().Maintainer
	res := s.val.ValidateNode(ctx, n)
	if err := s.store.MarkCheckResult(id, res, m.AvailableRecheck.Duration, m.UnavailableRecheck.Duration); err != nil {
		return nil, err
	}
	return map[string]any{"node": n.Addr(), "ok": res.OK, "anonymity": res.Anonymity,
		"exit_ip": res.ExitIP, "region": n.RegionLabel(), "reason": res.Reason}, nil
}

// fetchTask Quake 拉取；入库新增节点后追加一个验证轮任务（排队串行）。
func (s *Scheduler) fetchTask(ctx context.Context) (any, error) {
	if s.quake == nil || !s.live.Get().Sources.Quake.Enabled {
		return nil, fmt.Errorf("quake disabled")
	}
	raws, err := s.quake.Fetch(ctx)
	if err != nil {
		s.setLastInfo("fetch error: " + err.Error())
		return nil, err
	}
	res, err := s.store.UpsertNodes(raws)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.lastFetch = time.Now()
	s.mu.Unlock()
	result := map[string]any{
		"fetched": len(raws), "added": res.Added, "updated": res.Updated,
		"skipped_unavailable": res.SkippedUnavailable, "invalid": res.Invalid,
	}
	if b, e := json.Marshal(result); e == nil {
		s.store.SetMeta("last_fetch", string(b))
	}
	s.setLastInfo(fmt.Sprintf("fetch: fetched %d, added %d, blacklist skipped %d", len(raws), res.Added, res.SkippedUnavailable))
	if res.Added > 0 {
		s.SubmitRound("fetch")
	}
	return result, nil
}

// LastFetchInfo 供 Admin 展示最近一次拉取详情。
func (s *Scheduler) LastFetchInfo() string {
	v, _ := s.store.GetMeta("last_fetch")
	return v
}

func (s *Scheduler) setLastInfo(info string) {
	s.mu.Lock()
	s.lastInfo = info
	s.mu.Unlock()
}
