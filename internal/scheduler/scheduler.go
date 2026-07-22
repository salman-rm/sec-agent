// Package scheduler runs named tasks at fixed intervals.
// Tasks fire immediately on Start(), then repeat every Interval.
// Each task runs in the scheduler goroutine (sequential, not concurrent),
// so a slow task will delay the next tick — wrap expensive work in a
// goroutine inside the task function if needed.
// Panics inside task functions are recovered and logged.
package scheduler

import (
	"sync"
	"time"
)

// Logger is the minimal interface the scheduler needs.
type Logger interface {
	Infof(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// task describes a registered periodic job.
type task struct {
	name     string
	interval time.Duration
	fn       func()
	lastRun  time.Time
}

// Scheduler manages periodic tasks using a single background goroutine.
type Scheduler struct {
	mu     sync.Mutex
	tasks  []*task
	log    Logger
	ticker *time.Ticker
	quit   chan struct{}
	done   chan struct{}
}

// New returns a new, stopped Scheduler.
func New(log Logger) *Scheduler {
	return &Scheduler{
		log:  log,
		quit: make(chan struct{}),
		done: make(chan struct{}),
	}
}

// Every registers fn to be called every intervalSecs seconds.
// Must be called before Start().
func (s *Scheduler) Every(intervalSecs int, name string, fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tasks = append(s.tasks, &task{
		name:     name,
		interval: time.Duration(intervalSecs) * time.Second,
		fn:       fn,
	})
}

// Start launches the background goroutine.  All registered tasks fire
// immediately, then repeat on their configured interval.
func (s *Scheduler) Start() {
	s.ticker = time.NewTicker(10 * time.Second)
	go func() {
		defer close(s.done)

		// Fire all tasks immediately on startup.
		s.mu.Lock()
		tasks := s.tasks
		s.mu.Unlock()
		for _, t := range tasks {
			s.run(t)
		}

		// Main loop — check every tick.
		for {
			select {
			case <-s.quit:
				return
			case <-s.ticker.C:
				now := time.Now()
				s.mu.Lock()
				ts := s.tasks
				s.mu.Unlock()
				for _, t := range ts {
					if now.Sub(t.lastRun) >= t.interval {
						s.run(t)
					}
				}
			}
		}
	}()
}

// Stop signals the goroutine to exit and waits for it to finish.
func (s *Scheduler) Stop() {
	s.ticker.Stop()
	close(s.quit)
	<-s.done
}

// RunOnce triggers the named task immediately, regardless of its interval.
// Returns false if no task with that name is registered.
func (s *Scheduler) RunOnce(name string) bool {
	s.mu.Lock()
	var found *task
	for _, t := range s.tasks {
		if t.name == name {
			found = t
			break
		}
	}
	s.mu.Unlock()
	if found == nil {
		return false
	}
	go s.run(found)
	return true
}

func (s *Scheduler) run(t *task) {
	t.lastRun = time.Now()
	s.log.Infof("[scheduler] running task: %s", t.name)
	defer func() {
		if r := recover(); r != nil {
			s.log.Errorf("[scheduler] task %s panicked: %v", t.name, r)
		}
	}()
	t.fn()
}
