package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func testLogger(t *testing.T, cfg Config, options Options) (*Logger, *bytes.Buffer) {
	t.Helper()
	buffer := &bytes.Buffer{}
	options.Writer = buffer
	logger, err := New(cfg, options)
	if err != nil {
		t.Fatalf("building logger: %v", err)
	}
	return logger, buffer
}

func plainConfig() Config {
	caller := true
	return Config{Level: "debug", Format: "console", Color: "never", Caller: &caller}
}

func firstLine(t *testing.T, buffer *bytes.Buffer) []string {
	t.Helper()
	output := buffer.String()
	if !strings.HasSuffix(output, "\n") {
		t.Fatalf("expected a complete log line, got %q", output)
	}
	line := strings.TrimSuffix(output, "\n")
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("expected one log line, got %q", buffer.String())
	}
	columns := strings.Split(line, "\t")
	if len(columns) != 4 {
		t.Fatalf("columns = %d, want exactly 4: %q", len(columns), buffer.String())
	}
	return columns
}

func consoleEntryColumns(t *testing.T, color bool, entry zapcore.Entry) []string {
	t.Helper()
	line, err := newConsoleEncoder(color).EncodeEntry(entry, nil)
	if err != nil {
		t.Fatalf("encoding console entry: %v", err)
	}
	output := line.String()
	if !strings.HasSuffix(output, "\n") {
		t.Fatalf("expected a complete log line, got %q", output)
	}
	if count := strings.Count(strings.TrimSuffix(output, "\n"), "\t"); count != 3 {
		t.Fatalf("tabs = %d, want exactly 3: %q", count, output)
	}
	return strings.Split(strings.TrimSuffix(output, "\n"), "\t")
}

func TestConsoleFirstTwoColumnsAreUTCTimeAndCaller(t *testing.T) {
	logger, buffer := testLogger(t, plainConfig(), Options{})

	_, file, line, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	logger.Info(context.Background(), "provider request", zap.String("component", "provider_http"))

	columns := firstLine(t, buffer)
	if _, err := time.Parse("2006-01-02T15:04:05.000Z07:00", columns[0]); err != nil {
		t.Fatalf("timestamp %q is not UTC RFC3339: %v", columns[0], err)
	}
	wantCaller := fmt.Sprintf("%s:%d", filepath.Base(file), line+4)
	if caller := strings.TrimRight(columns[1], " "); caller != wantCaller {
		t.Errorf("caller = %q, want actual test callsite %q", caller, wantCaller)
	}
	if len(columns[1]) != 24 {
		t.Errorf("caller column width = %d, want 24: %q", len(columns[1]), columns[1])
	}
	if strings.Contains(columns[1], "logging.go:") || strings.Contains(columns[1], "encoder.go:") {
		t.Errorf("caller points at the logging wrapper: %q", columns[1])
	}
	if columns[2] != "info" {
		t.Errorf("level = %q, want info", columns[2])
	}
	if want := "provider request component=provider_http"; columns[3] != want {
		t.Errorf("message = %q, want %q", columns[3], want)
	}
}

func TestConsoleFourColumnsWithNoFieldsAndCallerSetting(t *testing.T) {
	for _, callerEnabled := range []bool{true, false} {
		name := "caller enabled"
		if !callerEnabled {
			name = "caller disabled"
		}
		t.Run(name, func(t *testing.T) {
			caller := callerEnabled
			cfg := Config{Level: "debug", Format: "console", Color: "never", Caller: &caller}
			logger, buffer := testLogger(t, cfg, Options{})
			logger.Info(context.Background(), "no context")

			columns := firstLine(t, buffer)
			if strings.Count(strings.TrimSuffix(buffer.String(), "\n"), "\t") != 3 {
				t.Fatalf("field-free record does not have exactly three separators: %q", buffer.String())
			}
			if callerEnabled && !strings.HasPrefix(columns[1], "logging_test.go:") {
				t.Errorf("caller column = %q", columns[1])
			}
			if !callerEnabled && columns[1] != strings.Repeat(" ", 24) {
				t.Errorf("caller disabled column = %q, want 24 spaces", columns[1])
			}
			if columns[2] != "info" || columns[3] != "no context" {
				t.Errorf("record = %q", buffer.String())
			}
		})
	}
}

func TestConsoleCallerColumnWidthAndLongCallerRetention(t *testing.T) {
	testCases := []struct {
		name string
		file string
		line int
		want string
	}{
		{name: "short", file: "api.go", line: 7, want: "api.go:7"},
		{name: "exact width", file: "provider_client.go", line: 12345, want: "provider_client.go:12345"},
		{name: "long", file: "logging_caller_padding_regression_test.go", line: 987654, want: "logging_caller_padding_regression_test.go:987654"},
	}
	for _, color := range []bool{false, true} {
		for _, testCase := range testCases {
			t.Run(fmt.Sprintf("%s/color=%t", testCase.name, color), func(t *testing.T) {
				entry := zapcore.Entry{
					Time:    time.Date(2026, time.October, 21, 12, 34, 56, 789000000, time.UTC),
					Level:   zapcore.InfoLevel,
					Caller:  zapcore.EntryCaller{Defined: true, File: "/deep/path/" + testCase.file, Line: testCase.line},
					Message: "message",
				}
				columns := consoleEntryColumns(t, color, entry)

				if caller := strings.TrimRight(columns[1], " "); caller != testCase.want {
					t.Errorf("caller = %q, want %q", caller, testCase.want)
				}
				if len(testCase.want) <= 24 {
					if len(columns[1]) != 24 {
						t.Errorf("caller column width = %d, want 24: %q", len(columns[1]), columns[1])
					}
				} else if columns[1] != testCase.want {
					t.Errorf("long caller = %q, want unchanged %q", columns[1], testCase.want)
				}
				if len(columns[0]) != 24 {
					t.Errorf("timestamp column width = %d, want 24: %q", len(columns[0]), columns[0])
				}
				wantLevel := "info"
				if color {
					wantLevel = "\x1b[32minfo\x1b[0m"
				}
				if columns[2] != wantLevel {
					t.Errorf("level = %q, want %q", columns[2], wantLevel)
				}
			})
		}
	}
}

func TestConsoleCallerDisabledPadsBlankColumn(t *testing.T) {
	for _, color := range []bool{false, true} {
		t.Run(fmt.Sprintf("color=%t", color), func(t *testing.T) {
			entry := zapcore.Entry{
				Time:    time.Date(2026, time.October, 21, 12, 34, 56, 789000000, time.UTC),
				Level:   zapcore.InfoLevel,
				Message: "message",
			}
			columns := consoleEntryColumns(t, color, entry)
			if want := strings.Repeat(" ", 24); columns[1] != want {
				t.Errorf("caller column = %q, want 24 spaces", columns[1])
			}
		})
	}
}

func TestConsoleColorisesSeverityAndOnlyURLValues(t *testing.T) {
	cfg := plainConfig()
	cfg.Color = "always"
	logger, buffer := testLogger(t, cfg, Options{})
	longURL := "https://api.twelvedata.com/time_series?symbol=AAPL&interval=1day&apikey=secret&padding=" + strings.Repeat("x", 300)

	logger.Debug(context.Background(), "debug event", zap.String("url", longURL))
	logger.Info(context.Background(), "info event", zap.String("symbol", "AAPL"))
	logger.Warn(context.Background(), "warn event")
	logger.Error(context.Background(), "error event")
	lines := strings.Split(strings.TrimSuffix(buffer.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("lines = %d, want 4: %q", len(lines), buffer.String())
	}
	if !strings.Contains(lines[0], "\x1b[38;5;141mdebug\x1b[0m") {
		t.Errorf("debug severity is not colourised: %q", lines[0])
	}
	if !strings.Contains(lines[1], "\x1b[32minfo\x1b[0m") {
		t.Errorf("info severity is not colourised: %q", lines[1])
	}
	if !strings.Contains(lines[2], "\x1b[33mwarn\x1b[0m") {
		t.Errorf("warn severity is not colourised: %q", lines[2])
	}
	if !strings.Contains(lines[3], "\x1b[31;1merror\x1b[0m") {
		t.Errorf("error severity is not colourised: %q", lines[3])
	}
	if !strings.Contains(lines[0], urlColor+"https://api.twelvedata.com/time_series?symbol=AAPL&interval=1day&apikey=[REDACTED]") {
		t.Errorf("URL is not sky blue: %q", lines[0])
	}
	if !strings.Contains(lines[0], "&padding="+strings.Repeat("x", 300)) {
		t.Errorf("URL was truncated: %q", lines[0])
	}
	if strings.Contains(lines[1], urlColor) {
		t.Errorf("a non-URL string was colourised: %q", lines[1])
	}
	if strings.Contains(lines[0], "secret") {
		t.Errorf("URL secret was not redacted: %q", lines[0])
	}
}

func TestNOColorAndJSONNeverEmitANSI(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	tty := true
	cfg := plainConfig()
	cfg.Color = "auto"
	logger, buffer := testLogger(t, cfg, Options{TTY: &tty})
	logger.Error(context.Background(), "plain", zap.String("url", "https://api.test/x?token=secret"))
	if strings.Contains(buffer.String(), "\x1b") {
		t.Errorf("NO_COLOR auto output contains ANSI: %q", buffer.String())
	}

	buffer.Reset()
	cfg.Color = "always"
	logger, buffer = testLogger(t, cfg, Options{TTY: &tty})
	logger.Info(context.Background(), "forced")
	if !strings.Contains(buffer.String(), "\x1b") {
		t.Error("color always did not emit ANSI under NO_COLOR")
	}

	buffer.Reset()
	cfg.Format = "json"
	logger, buffer = testLogger(t, cfg, Options{TTY: &tty})
	logger.Error(context.Background(), "json", zap.String("url", "https://api.test/x?token=secret"))
	if strings.Contains(buffer.String(), "\x1b") {
		t.Errorf("JSON output contains ANSI: %q", buffer.String())
	}
	if strings.Contains(buffer.String(), "secret") {
		t.Errorf("JSON URL secret was not redacted: %q", buffer.String())
	}
}

func TestWithPreservesCustomEncoderAndFourColumns(t *testing.T) {
	logger, buffer := testLogger(t, plainConfig(), Options{})
	child := logger.With(zap.String("component", "service.price"))
	child.Info(context.Background(), "child", zap.Int("count", 3))
	columns := firstLine(t, buffer)
	if !strings.HasPrefix(columns[1], "logging_test.go:") {
		t.Fatalf("caller column is not second: %q", buffer.String())
	}
	if columns[2] != "info" {
		t.Fatalf("column order changed after With: %q", buffer.String())
	}
	if want := "child component=service.price count=3"; columns[3] != want {
		t.Errorf("message = %q, want %q", columns[3], want)
	}
}

func TestConsoleKeepsBoundAndCallFieldsInOneMessageColumn(t *testing.T) {
	cfg := plainConfig()
	cfg.Color = "always"
	logger, buffer := testLogger(t, cfg, Options{})
	padding := strings.Repeat("x", 300)
	longURL := "https://api.twelvedata.com/time_series?symbol=AAPL&interval=1day&apikey=secret&padding=" + padding
	redactedURL := "https://api.twelvedata.com/time_series?symbol=AAPL&interval=1day&apikey=[REDACTED]&padding=" + padding

	child := logger.With(
		zap.String("component", "service.tabs\tinside\nkey"),
		zap.String("request_id", "req-123"),
		zap.String("weird\tkey\n", "bound\tvalue\nnext"),
	)
	child.Error(context.Background(), "provider failed",
		zap.String("url", longURL),
		zap.Error(errors.New("dial\nfailed\tnow")),
		zap.String("note", "line1\nline2\tend\x1b[31m"),
	)

	line := strings.TrimSuffix(buffer.String(), "\n")
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("field values injected a literal newline: %q", line)
	}
	if count := strings.Count(line, "\t"); count != 3 {
		t.Fatalf("tabs = %d, want exactly 3 separators: %q", count, line)
	}
	columns := strings.Split(line, "\t")
	if len(columns) != 4 {
		t.Fatalf("columns = %d, want exactly 4: %q", len(columns), line)
	}
	if columns[2] != "\x1b[31;1merror\x1b[0m" {
		t.Errorf("level column = %q", columns[2])
	}

	for _, expected := range []string{
		"provider failed component=service.tabs\\tinside\\nkey",
		"request_id=req-123",
		"weird\\tkey\\n=bound\\tvalue\\nnext",
		"url=" + urlColor + redactedURL + ansiReset,
		"error=dial\\nfailed\\tnow",
		"note=line1\\nline2\\tend",
	} {
		if !strings.Contains(columns[3], expected) {
			t.Errorf("message column is missing %q: %q", expected, columns[3])
		}
	}
	for _, unexpected := range []string{"secret", "\x1b[31m"} {
		if strings.Contains(columns[3], unexpected) {
			t.Errorf("message column contains %q: %q", unexpected, columns[3])
		}
	}
}

func TestJSONModeKeepsStructuredFieldsSeparate(t *testing.T) {
	cfg := plainConfig()
	cfg.Format = "json"
	logger, buffer := testLogger(t, cfg, Options{})
	logger.Info(context.Background(), "structured",
		zap.String("url", "https://api.test/x?token=secret"),
		zap.Int("status", 200),
	)

	var entry map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &entry); err != nil {
		t.Fatalf("decoding JSON log: %v: %s", err, buffer.String())
	}
	if entry["message"] != "structured" || entry["level"] != "info" || entry["status"] != float64(200) {
		t.Errorf("unexpected JSON structure: %s", buffer.String())
	}
	if _, ok := entry["caller"]; !ok {
		t.Errorf("JSON caller field is missing: %s", buffer.String())
	}
	if urlValue, _ := entry["url"].(string); !strings.Contains(urlValue, "token=[REDACTED]") {
		t.Errorf("JSON URL was not redacted: %s", buffer.String())
	}
}

func TestConcurrentWritesProduceWholeLines(t *testing.T) {
	logger, buffer := testLogger(t, plainConfig(), Options{})
	var wait sync.WaitGroup
	for worker := 0; worker < 20; worker++ {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			for index := 0; index < 20; index++ {
				logger.Info(context.Background(), "concurrent", zap.Int("worker", worker), zap.Int("index", index))
			}
		}(worker)
	}
	wait.Wait()
	lines := strings.Split(strings.TrimSuffix(buffer.String(), "\n"), "\n")
	if len(lines) != 400 {
		t.Fatalf("lines = %d, want 400", len(lines))
	}
	for _, line := range lines {
		columns := strings.Split(line, "\t")
		if len(columns) != 4 || !strings.Contains(columns[1], "logging_test.go:") || !strings.HasPrefix(columns[3], "concurrent worker=") {
			t.Fatalf("interleaved or malformed line: %q", line)
		}
	}
}

func TestRedactURLRedactsSecretsWithoutTruncating(t *testing.T) {
	raw := "https://user:pass@api.example.com/v1/path?symbol=AAPL&APIKEY=one&apikey=two&key=three&token=four&access_token=five&password=six&secret=seven&x=1#fragment"
	redacted := RedactURL(raw, "configured-secret")
	for _, secret := range []string{"user:pass", "user@", "one", "two", "three", "four", "five", "six", "seven", "fragment"} {
		if strings.Contains(redacted, secret) {
			t.Errorf("redacted URL still contains %q: %s", secret, redacted)
		}
	}
	for _, keep := range []string{"https://[REDACTED]@api.example.com/v1/path", "symbol=AAPL", "x=1"} {
		if !strings.Contains(redacted, keep) {
			t.Errorf("redacted URL lost %q: %s", keep, redacted)
		}
	}
	if strings.Count(redacted, "[REDACTED]") < 8 {
		t.Errorf("not every secret value was redacted: %s", redacted)
	}
}

func TestRedactURLHandlesInvalidEscapesRepeatedKeysAndConfiguredSecrets(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		secret string
	}{
		{"repeated keys", "https://api.test/q?apikey=one&apikey=two&Api_Key=three", ""},
		{"invalid escape", "https://api.test/q?apikey=abc&symbol=%zz&token=def", ""},
		{"configured path secret", "https://api.test/key/configured-secret/time_series?symbol=AAPL&other=configured-secret", "configured-secret"},
		{"bad url", "://bad?token=leak", ""},
		{"control characters", "https://api.test/q?symbol=AAPL&apikey=secret\x1b[31m\nnext", ""},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			redacted := RedactURL(testCase.raw, testCase.secret)
			for _, leak := range []string{"one", "two", "three", "abc", "def", "leak", "\x1b", "\n"} {
				if leak != "" && strings.Contains(redacted, leak) {
					t.Errorf("redacted URL leaks %q: %s", leak, redacted)
				}
			}
			if testCase.secret != "" && strings.Contains(redacted, testCase.secret) {
				t.Errorf("configured secret leaked: %s", redacted)
			}
		})
	}
}

func TestSafeErrorRemovesURLSecretsAndControlCharacters(t *testing.T) {
	urlError := &url.Error{Op: "Get", URL: "https://api.test/q?apikey=secret\x1b[31m", Err: errors.New("dial failed")}
	formatted := SafeError(urlError)
	if strings.Contains(formatted, "secret") || strings.Contains(formatted, "\x1b") || strings.Contains(formatted, "https://") {
		t.Errorf("safe error leaks transport detail: %q", formatted)
	}
	if !strings.Contains(formatted, "Get failed") || !strings.Contains(formatted, "dial failed") {
		t.Errorf("safe error dropped the useful cause: %q", formatted)
	}
}

type secretStringer string

func (s secretStringer) String() string { return string(s) }

func TestNestedGenericAndStringerFieldsAreSanitized(t *testing.T) {
	cfg := plainConfig()
	cfg.Format = "json"
	logger, buffer := testLogger(t, cfg, Options{Secrets: []string{"configured-secret"}})
	logger.Info(context.Background(), "nested",
		zap.String("password", "top-level-secret"),
		zap.Any("meta", map[string]any{
			"password": "top-secret",
			"nested":   map[string]any{"token": "nested-token", "url": "https://api.test/q?apikey=query-secret"},
			"note":     "value\x1b[31m\nnext",
		}),
		zap.Stringer("stringer", secretStringer("configured-secret\x1b[0m")),
	)
	output := buffer.String()
	for _, leak := range []string{"top-level-secret", "top-secret", "nested-token", "query-secret", "configured-secret", "\x1b"} {
		if strings.Contains(output, leak) {
			t.Errorf("nested or stringer field leaked %q: %s", leak, output)
		}
	}
	if strings.Count(output, "[REDACTED]") < 5 {
		t.Errorf("nested fields were not redacted: %s", output)
	}
	if strings.Contains(output, "\nnext") {
		t.Errorf("control characters were not made single-line: %s", output)
	}
}

func TestSanitizeTextRedactsInlineSecretParameters(t *testing.T) {
	text := SanitizeText("provider says apikey=secret token='value' password = " + "hunter2" + " and key=abc")
	for _, leak := range []string{"secret", "value", "hunter2", "abc"} {
		if strings.Contains(text, leak) {
			t.Errorf("inline secret %q leaked: %s", leak, text)
		}
	}
	if !strings.Contains(text, "provider says") || !strings.Contains(text, "and") {
		t.Errorf("non-secret text was lost: %s", text)
	}
}

func TestConfigRejectsInvalidLoggingSettings(t *testing.T) {
	for name, cfg := range map[string]Config{
		"level":  {Level: "trace", Format: "console", Color: "auto"},
		"format": {Level: "info", Format: "text", Color: "auto"},
		"color":  {Level: "info", Format: "console", Color: "sometimes"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.ApplyDefaults()
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid logging setting was accepted")
			}
		})
	}
}

func TestCorrelationComposesWithStoredLogger(t *testing.T) {
	logger, buffer := testLogger(t, plainConfig(), Options{})
	ctx := WithRequestID(context.Background(), "request-123")
	ctx = WithLogger(ctx, logger)
	ctx = WithTaskCorrelation(ctx, "task-456")
	From(ctx).Info(ctx, "correlated")
	line := buffer.String()
	if strings.Count(line, "request_id=request-123") != 1 || strings.Count(line, "task_id=task-456") != 1 {
		t.Fatalf("correlation composition = %q", line)
	}
}

func TestStoredLoggerUsesReplacedRequestAndLaterTaskOnce(t *testing.T) {
	logger, buffer := testLogger(t, plainConfig(), Options{})
	ctx := WithRequestID(context.Background(), "request-a")
	ctx = WithLogger(ctx, logger)
	ctx = WithTaskCorrelation(ctx, "task-1")
	ctx = WithLogger(ctx, From(ctx))
	ctx = WithRequestID(ctx, "request-b")
	From(ctx).Info(ctx, "replaced")
	line := buffer.String()
	if strings.Count(line, "request_id=request-b") != 1 || strings.Contains(line, "request-a") ||
		strings.Count(line, "task_id=task-1") != 1 {
		t.Fatalf("stored correlation = %q", line)
	}
}

func TestCorrelationIDsPassThroughConfiguredSecretFilter(t *testing.T) {
	logger, buffer := testLogger(t, plainConfig(), Options{Secrets: []string{"request-secret"}})
	ctx := WithRequestID(context.Background(), "request-secret")
	ctx = WithLogger(ctx, logger)
	From(ctx).Info(ctx, "secret id")
	if strings.Contains(buffer.String(), "request-secret") {
		t.Fatalf("correlation secret leaked: %q", buffer.String())
	}
}

func TestEndpointAndValueBytesDoNotExposeValues(t *testing.T) {
	endpoint := Endpoint("https://user:password@example.test/v1?token=secret#fragment")
	if endpoint != "https://example.test/v1" || strings.Contains(endpoint, "secret") {
		t.Fatalf("endpoint = %q", endpoint)
	}
	value := map[string]string{"prompt": "private"}
	if size := ValueBytes(value); size != len(`{"prompt":"private"}`) {
		t.Fatalf("ValueBytes = %d", size)
	}
}
