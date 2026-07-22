// Package logger provides a simple levelled logger that writes to both
// a rotating log file and stdout simultaneously.
package logger

import (
	"fmt"
	"io"
	"log"
	"os"
)

// Logger wraps Go's stdlib logger with INFO / WARN / ERROR / DEBUG levels.
type Logger struct {
	info  *log.Logger
	warn  *log.Logger
	err   *log.Logger
	debug *log.Logger
}

// New opens (or creates) logFile and returns a Logger that writes to both
// the file and stdout.
func New(logFile string) (*Logger, error) {
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, fmt.Errorf("open log file %q: %w", logFile, err)
	}
	mw := io.MultiWriter(os.Stdout, f)
	flags := log.Ldate | log.Ltime
	return &Logger{
		info:  log.New(mw, "INFO  ", flags),
		warn:  log.New(mw, "WARN  ", flags),
		err:   log.New(mw, "ERROR ", flags),
		debug: log.New(mw, "DEBUG ", flags),
	}, nil
}

func (l *Logger) Info(msg string)                              { l.info.Println(msg) }
func (l *Logger) Warn(msg string)                              { l.warn.Println(msg) }
func (l *Logger) Error(msg string)                             { l.err.Println(msg) }
func (l *Logger) Debug(msg string)                             { l.debug.Println(msg) }
func (l *Logger) Infof(f string, a ...interface{})             { l.info.Printf(f+"\n", a...) }
func (l *Logger) Warnf(f string, a ...interface{})             { l.warn.Printf(f+"\n", a...) }
func (l *Logger) Errorf(f string, a ...interface{})            { l.err.Printf(f+"\n", a...) }
func (l *Logger) Debugf(f string, a ...interface{})            { l.debug.Printf(f+"\n", a...) }
