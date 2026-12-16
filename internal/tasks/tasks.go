// Package tasks provides a bounded-concurrency, persistent deployment task
// queue. Tasks never carry secret material in their persisted metadata; they
// reference entity IDs and execute through registered runners.
package tasks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"relaycat/internal/audit"
	"relaycat/internal/model"
	"relaycat/internal/remote"
	"relaycat/internal/ssh"
)

// Task type identifiers.
const (
	TypeBootstrapServer  = "bootstrap_server"
	TypeInstallSingBox   = "install_singbox"
	TypeApplyConfig      = "apply_config"
	TypeServiceAction    = "service_action"
	TypeGrantAccess      = "grant_access"
	TypeRevokeCredential = "revoke_credential"
	TypeRotateDeviceKey  = "rotate_device_key"
	TypeRotateServerKey  = "rotate_server_key"
	TypeDeviceDisable    = "device_disable"
	TypeDeviceEnable     = "device_enable"
	TypeDeviceRevoke     = "device_revoke"
)

// Store persists task metadata; implemented by store.Store.
type Store interface {
	SaveTask(ctx context.Context, t *model.TaskInfo) error
	ListTasks(ctx context.Context) ([]model.TaskInfo, error)
}

// Runner executes one task. setMessage updates progress for the UI.
type Runner func(ctx context.Context, task *model.TaskInfo, setMessage func(string)) (map[string]any, error)

var (
	ErrQueueFull       = errors.New("task queue is full")
	ErrUnknownTaskType = errors.New("unknown task type")
)

// Manager owns the task queue and worker pool.
type Manager struct {
	mu         sync.Mutex
	tasks      map[string]*model.TaskInfo
	runners    map[string]Runner
	queue      chan string
	store      Store
	audit      *audit.Logger
	workers    int
	baseCtx    context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	started    bool
	loaded     bool
	now        func() time.Time
	onActivity func()
}

// NewManager creates a task manager. Call Start once at process startup.
func NewManager(store Store, auditLog *audit.Logger, workers int) *Manager {
	if workers < 1 {
		workers = 1
	}
	if workers > 8 {
		workers = 8
	}
	return &Manager{
		tasks:   map[string]*model.TaskInfo{},
		runners: map[string]Runner{},
		queue:   make(chan string, 128),
		store:   store,
		audit:   auditLog,
		workers: workers,
		now:     time.Now,
	}
}

// SetOnActivity registers a callback fired whenever task state changes.
func (m *Manager) SetOnActivity(fn func()) {
	m.mu.Lock()
	m.onActivity = fn
	m.mu.Unlock()
}

func (m *Manager) activity() {
	m.mu.Lock()
	fn := m.onActivity
	m.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// Register binds a task type to its runner. Must be called before Start/Enqueue.
func (m *Manager) Register(taskType string, runner Runner) {
	m.mu.Lock()
	m.runners[taskType] = runner
	m.mu.Unlock()
}

// Start launches the worker pool.
func (m *Manager) Start() {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.baseCtx, m.cancel = context.WithCancel(context.Background())
	m.started = true
	m.mu.Unlock()
	for i := 0; i < m.workers; i++ {
		m.wg.Add(1)
		go m.worker()
	}
}

// Stop cancels running tasks and waits for workers. Used at process shutdown.
func (m *Manager) Stop() {
	m.mu.Lock()
	cancel := m.cancel
	started := m.started
	m.mu.Unlock()
	if !started {
		return
	}
	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func copyTask(t *model.TaskInfo) *model.TaskInfo {
	c := *t
	if t.StartedAt != nil {
		v := *t.StartedAt
		c.StartedAt = &v
	}
	if t.FinishedAt != nil {
		v := *t.FinishedAt
		c.FinishedAt = &v
	}
	if t.Result != nil {
		c.Result = make(map[string]any, len(t.Result))
		for k, v := range t.Result {
			c.Result[k] = v
		}
	}
	return &c
}

func (m *Manager) persist(t *model.TaskInfo) {
	if m.store == nil || t == nil {
		return
	}
	c := copyTask(t)
	_ = m.store.SaveTask(context.Background(), c)
}

// Load restores persisted tasks after the Vault is unlocked. Tasks that were
// queued/running when the previous process stopped are marked failed because
// their remote effects cannot be assumed to have completed.
func (m *Manager) Load(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	m.mu.Lock()
	if m.loaded {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	persisted, err := m.store.ListTasks(ctx)
	if err != nil {
		return err
	}
	now := m.now().UTC()
	var changed []*model.TaskInfo
	m.mu.Lock()
	for i := range persisted {
		t := persisted[i]
		if _, exists := m.tasks[t.ID]; exists {
			continue
		}
		if t.Status == model.TaskQueued || t.Status == model.TaskRunning {
			t.Status = model.TaskFailed
			t.Error = "应用退出或 Vault 锁定导致任务中断；请检查服务器状态后重试"
			t.Message = "已中断"
			t.FinishedAt = &now
			changed = append(changed, copyTask(&t))
		}
		m.tasks[t.ID] = &t
	}
	m.loaded = true
	m.mu.Unlock()
	for _, t := range changed {
		m.persist(t)
	}
	return nil
}

// Enqueue persists a new task and adds it to the queue. Task ID, status and
// timestamps are assigned here. Title must be short and non-secret.
func (m *Manager) Enqueue(ctx context.Context, task *model.TaskInfo) (*model.TaskInfo, error) {
	if task == nil {
		return nil, errors.New("nil task")
	}
	m.mu.Lock()
	_, ok := m.runners[task.Type]
	started := m.started
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownTaskType, task.Type)
	}
	if !started {
		return nil, errors.New("task manager is not started")
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	task.ID = id
	task.Status = model.TaskQueued
	task.Message = "排队中"
	task.Error = ""
	task.RolledBack = false
	task.CreatedAt = m.now().UTC()
	task.StartedAt = nil
	task.FinishedAt = nil
	if err := m.store.SaveTask(ctx, task); err != nil {
		return nil, fmt.Errorf("persist task: %w", err)
	}
	m.mu.Lock()
	m.tasks[id] = copyTask(task)
	m.mu.Unlock()
	select {
	case m.queue <- id:
	case <-ctx.Done():
		m.markFailedBeforeStart(id, "任务入队被取消")
		return nil, ctx.Err()
	}
	m.activity()
	return copyTask(task), nil
}

func (m *Manager) markFailedBeforeStart(id, reason string) {
	now := m.now().UTC()
	m.mu.Lock()
	t, ok := m.tasks[id]
	if ok {
		t.Status = model.TaskFailed
		t.Error = reason
		t.Message = "失败"
		t.FinishedAt = &now
	}
	var snap *model.TaskInfo
	if ok {
		snap = copyTask(t)
	}
	m.mu.Unlock()
	if snap != nil {
		m.persist(snap)
	}
}

// Get returns a copy of one task.
func (m *Manager) Get(id string) (*model.TaskInfo, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return nil, false
	}
	return copyTask(t), true
}

// List returns tasks newest-first, up to limit (0 = all).
func (m *Manager) List(limit int) []model.TaskInfo {
	m.mu.Lock()
	out := make([]model.TaskInfo, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, *copyTask(t))
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ActiveCount returns the number of queued or running tasks.
func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, t := range m.tasks {
		if t.Status == model.TaskQueued || t.Status == model.TaskRunning {
			n++
		}
	}
	return n
}

// HasActive reports whether any task is queued or running.
func (m *Manager) HasActive() bool { return m.ActiveCount() > 0 }

func (m *Manager) worker() {
	defer m.wg.Done()
	for {
		select {
		case <-m.baseCtx.Done():
			return
		case id := <-m.queue:
			m.run(id)
		}
	}
}

func sanitizeTaskError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToValidUTF8(err.Error(), "?")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
	if len(s) > 1200 {
		s = s[:1200] + "…"
	}
	return s
}

func (m *Manager) run(id string) {
	now := m.now().UTC()
	m.mu.Lock()
	t, ok := m.tasks[id]
	if !ok || t.Status != model.TaskQueued {
		m.mu.Unlock()
		return
	}
	runner := m.runners[t.Type]
	t.Status = model.TaskRunning
	t.StartedAt = &now
	t.Message = "正在执行"
	job := copyTask(t)
	baseCtx := m.baseCtx
	m.mu.Unlock()
	m.persist(job)
	m.activity()

	setMessage := func(msg string) {
		msg = strings.TrimSpace(msg)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		m.mu.Lock()
		if cur, ok := m.tasks[id]; ok && cur.Status == model.TaskRunning {
			cur.Message = msg
		}
		var snap *model.TaskInfo
		if cur, ok := m.tasks[id]; ok {
			snap = copyTask(cur)
		}
		m.mu.Unlock()
		if snap != nil {
			m.persist(snap)
		}
		m.activity()
	}

	ctx, cancel := context.WithTimeout(baseCtx, 8*time.Minute)
	defer cancel()
	var result map[string]any
	var runErr error
	if runner == nil {
		runErr = fmt.Errorf("%w: %s", ErrUnknownTaskType, job.Type)
	} else {
		func() {
			defer func() {
				if r := recover(); r != nil {
					runErr = fmt.Errorf("task runner panic: %v", r)
				}
			}()
			result, runErr = runner(ctx, job, setMessage)
		}()
	}

	finish := m.now().UTC()
	rolledBack := false
	if runErr != nil {
		if re, ok := remote.AsError(runErr); ok && re.RolledBack {
			rolledBack = true
		}
	}
	m.mu.Lock()
	if cur, ok := m.tasks[id]; ok {
		cur.FinishedAt = &finish
		cur.Result = result
		if runErr == nil {
			cur.Status = model.TaskSucceeded
			cur.Message = "已完成"
			cur.Error = ""
		} else {
			cur.Status = model.TaskFailed
			cur.Message = "失败"
			cur.Error = sanitizeTaskError(runErr)
			cur.RolledBack = rolledBack
		}
		job = copyTask(cur)
	}
	m.mu.Unlock()
	m.persist(job)
	m.activity()

	if m.audit != nil {
		details := map[string]any{"task_id": id, "task_type": job.Type}
		if job.ServerID != "" {
			details["server_id"] = job.ServerID
		}
		if job.DeviceID != "" {
			details["device_id"] = job.DeviceID
		}
		if runErr != nil {
			details["rolled_back"] = rolledBack
			if sshmgr.IsHostKeyChanged(runErr) {
				m.audit.Log(context.Background(), "ssh.host_key_changed", "server", job.ServerID, "failure", map[string]any{"task_id": id})
			}
			m.audit.Log(context.Background(), "task.failed", "task", id, "failure", details)
		} else {
			m.audit.Log(context.Background(), "task.succeeded", "task", id, "success", details)
		}
	}
}
