package logging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mattn/go-isatty"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// Options configure writer selection and redaction. Writer defaults to stdout.
// TTY overrides auto detection; it exists for tests and explicit deployments.
type Options struct {
	Writer  io.Writer
	TTY     *bool
	Secrets []string
}

// Logger is the service logger. It embeds Zap and keeps the configured secrets
// for defence-in-depth redaction of every field. Use From(ctx) when logging
// inside a request so the request_id field is present; the level methods keep
// the fields of the logger they are called on.
type Logger struct {
	zap       *zap.Logger
	secrets   []string
	requestID string
	taskID    string
}

var defaultLogger atomic.Pointer[Logger]

func init() {
	logger, err := New(DefaultConfig(), Options{Writer: os.Stdout})
	if err == nil {
		defaultLogger.Store(logger)
	}
}

// Default returns the process logger. Startup failures before configuration are
// reported through this bootstrap logger.
func Default() *Logger {
	if logger := defaultLogger.Load(); logger != nil {
		return logger
	}
	return &Logger{zap: zap.NewNop()}
}

// SetDefault installs the process logger. Tests use it to capture output.
func SetDefault(logger *Logger) {
	if logger != nil {
		defaultLogger.Store(logger)
	}
}

// New builds the logger. Console output is always stdout when Writer is absent;
// JSON output never carries ANSI escapes.
func New(cfg Config, options Options) (*Logger, error) {
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	level := zapcore.InfoLevel
	switch strings.ToLower(strings.TrimSpace(cfg.Level)) {
	case "debug":
		level = zapcore.DebugLevel
	case "info":
		level = zapcore.InfoLevel
	case "warn":
		level = zapcore.WarnLevel
	case "error":
		level = zapcore.ErrorLevel
	}

	format := strings.ToLower(strings.TrimSpace(cfg.Format))
	color := resolveColor(cfg.Color, options)
	var encoder zapcore.Encoder
	if format == "json" {
		encoder = zapcore.NewJSONEncoder(jsonEncoderConfig())
	} else {
		encoder = newConsoleEncoder(color)
	}

	writer := options.Writer
	if writer == nil {
		writer = os.Stdout
	}
	core := zapcore.NewCore(encoder, zapcore.Lock(zapcore.AddSync(writer)), level)
	// Info/Warn/Error delegate through one shared log method, so two frames are
	// skipped to keep the reported call site on the application caller.
	zapOptions := []zap.Option{zap.AddCallerSkip(2)}
	if cfg.CallerEnabled() {
		zapOptions = append(zapOptions, zap.AddCaller())
	}
	return &Logger{zap: zap.New(core, zapOptions...), secrets: append([]string(nil), options.Secrets...)}, nil
}

func resolveColor(setting string, options Options) bool {
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "always":
		return true
	case "never":
		return false
	}
	if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" {
		return false
	}
	if options.TTY != nil {
		return *options.TTY
	}
	file, ok := options.Writer.(*os.File)
	if options.Writer == nil {
		file = os.Stdout
		ok = true
	}
	if !ok {
		return false
	}
	return isatty.IsTerminal(file.Fd()) || isatty.IsCygwinTerminal(file.Fd())
}

func jsonEncoderConfig() zapcore.EncoderConfig {
	return zapcore.EncoderConfig{
		TimeKey:    "timestamp",
		LevelKey:   "level",
		NameKey:    "logger",
		CallerKey:  "caller",
		MessageKey: "message",
		LineEnding: zapcore.DefaultLineEnding,
		EncodeTime: func(value time.Time, encoder zapcore.PrimitiveArrayEncoder) {
			encoder.AppendString(value.UTC().Format("2006-01-02T15:04:05.000Z07:00"))
		},
		EncodeLevel:  zapcore.LowercaseLevelEncoder,
		EncodeCaller: zapcore.ShortCallerEncoder,
	}
}

// Debug logs at debug level.
func (l *Logger) Debug(ctx context.Context, message string, fields ...zap.Field) {
	l.log(ctx, zapcore.DebugLevel, message, fields...)
}

// Info logs at info level.
func (l *Logger) Info(ctx context.Context, message string, fields ...zap.Field) {
	l.log(ctx, zapcore.InfoLevel, message, fields...)
}

// Warn logs at warn level.
func (l *Logger) Warn(ctx context.Context, message string, fields ...zap.Field) {
	l.log(ctx, zapcore.WarnLevel, message, fields...)
}

// Error logs at error level.
func (l *Logger) Error(ctx context.Context, message string, fields ...zap.Field) {
	l.log(ctx, zapcore.ErrorLevel, message, fields...)
}

func (l *Logger) log(_ context.Context, level zapcore.Level, message string, fields ...zap.Field) {
	if l == nil || l.zap == nil {
		return
	}
	prepared := l.prepare(fields)
	if l.requestID != "" && !hasLogField(prepared, "request_id") {
		prepared = append(prepared, zap.String("request_id", SanitizeText(l.requestID, l.secrets...)))
	}
	if l.taskID != "" && !hasLogField(prepared, "task_id") {
		prepared = append(prepared, zap.String("task_id", SanitizeText(l.taskID, l.secrets...)))
	}
	message = SanitizeText(message, l.secrets...)
	switch level {
	case zapcore.DebugLevel:
		l.zap.Debug(message, prepared...)
	case zapcore.WarnLevel:
		l.zap.Warn(message, prepared...)
	case zapcore.ErrorLevel:
		l.zap.Error(message, prepared...)
	default:
		l.zap.Info(message, prepared...)
	}
}

func (l *Logger) prepare(fields []zap.Field) []zap.Field {
	prepared := make([]zap.Field, 0, len(fields))
	for _, field := range fields {
		if field.Type != zapcore.SkipType && isSecretKey(field.Key) {
			prepared = append(prepared, zap.String(field.Key, "[REDACTED]"))
			continue
		}
		switch field.Type {
		case zapcore.StringType:
			value := field.String
			if field.Key == "url" {
				value = RedactURL(value, l.secrets...)
			} else {
				value = SanitizeText(value, l.secrets...)
			}
			prepared = append(prepared, zap.String(field.Key, value))
		case zapcore.ErrorType:
			if err, ok := field.Interface.(error); ok {
				prepared = append(prepared, zap.String(field.Key, SanitizeText(SafeError(err), l.secrets...)))
			} else {
				prepared = append(prepared, field)
			}
		case zapcore.StringerType:
			prepared = append(prepared, zap.String(field.Key, SanitizeText(fmt.Sprint(field.Interface), l.secrets...)))
		case zapcore.ByteStringType:
			if value, ok := field.Interface.([]byte); ok {
				prepared = append(prepared, zap.String(field.Key, SanitizeText(string(value), l.secrets...)))
			} else {
				prepared = append(prepared, field)
			}
		case zapcore.ReflectType:
			prepared = append(prepared, zap.Any(field.Key, l.sanitizeAny(field.Key, field.Interface, 0)))
		case zapcore.ObjectMarshalerType:
			if marshaler, ok := field.Interface.(zapcore.ObjectMarshaler); ok {
				object := zapcore.NewMapObjectEncoder()
				_ = marshaler.MarshalLogObject(object)
				prepared = append(prepared, zap.Any(field.Key, l.sanitizeAny(field.Key, object.Fields, 0)))
			} else {
				prepared = append(prepared, field)
			}
		case zapcore.ArrayMarshalerType:
			prepared = append(prepared, zap.String(field.Key, SanitizeText(fmt.Sprint(field.Interface), l.secrets...)))
		default:
			prepared = append(prepared, field)
		}
	}
	return prepared
}

// sanitizeAny normalises the generic field types Zap exposes so JSON mode
// cannot bypass redaction through a nested map, stringer or reflected value.
// The depth and collection limits keep an accidental large payload bounded.
func (l *Logger) sanitizeAny(key string, value any, depth int) any {
	if value == nil {
		return nil
	}
	if depth > 4 {
		return "[depth limit]"
	}
	switch typed := value.(type) {
	case string:
		if key == "url" || looksLikeURL(typed) {
			return RedactURL(typed, l.secrets...)
		}
		return SanitizeText(typed, l.secrets...)
	case error:
		return SanitizeText(SafeError(typed), l.secrets...)
	case fmt.Stringer:
		return SanitizeText(typed.String(), l.secrets...)
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return typed
	case map[string]any:
		result := make(map[string]any, len(typed))
		count := 0
		for childKey, childValue := range typed {
			if count >= 32 {
				result["[more]"] = "[truncated]"
				break
			}
			if isSecretKey(childKey) {
				result[childKey] = "[REDACTED]"
			} else {
				result[childKey] = l.sanitizeAny(childKey, childValue, depth+1)
			}
			count++
		}
		return result
	case map[string]string:
		result := make(map[string]string, len(typed))
		count := 0
		for childKey, childValue := range typed {
			if count >= 32 {
				result["[more]"] = "[truncated]"
				break
			}
			if isSecretKey(childKey) {
				result[childKey] = "[REDACTED]"
			} else if childKey == "url" || looksLikeURL(childValue) {
				result[childKey] = RedactURL(childValue, l.secrets...)
			} else {
				result[childKey] = SanitizeText(childValue, l.secrets...)
			}
			count++
		}
		return result
	case []any:
		limit := len(typed)
		if limit > 32 {
			limit = 32
		}
		result := make([]any, 0, limit+1)
		for _, child := range typed[:limit] {
			result = append(result, l.sanitizeAny(key, child, depth+1))
		}
		if len(typed) > limit {
			result = append(result, "[truncated]")
		}
		return result
	case []string:
		limit := len(typed)
		if limit > 32 {
			limit = 32
		}
		result := make([]string, 0, limit+1)
		for _, child := range typed[:limit] {
			result = append(result, SanitizeText(child, l.secrets...))
		}
		if len(typed) > limit {
			result = append(result, "[truncated]")
		}
		return result
	default:
		return SanitizeText(fmt.Sprint(value), l.secrets...)
	}
}

// With clones the logger with fields. The custom console encoder, four-column
// layout and inline context survive because the clone shares the core.
func (l *Logger) With(fields ...zap.Field) *Logger {
	if l == nil || l.zap == nil {
		return l
	}
	return &Logger{zap: l.zap.With(l.prepare(fields)...), secrets: l.secrets, requestID: l.requestID, taskID: l.taskID}
}

// WithSecrets returns a logger that redacts additional provider-owned values.
// Adapters use it so an API key is protected even when the process logger was
// built without that adapter's configuration.
func (l *Logger) WithSecrets(secrets ...string) *Logger {
	if l == nil {
		return l
	}
	merged := append([]string(nil), l.secrets...)
	merged = append(merged, secrets...)
	return &Logger{zap: l.zap, secrets: merged, requestID: l.requestID, taskID: l.taskID}
}

// ErrField is zap.Error without its unsafe formatter. The configured secrets
// are applied by the logger before the field is written.
func ErrField(err error) zap.Field {
	if err == nil {
		return zap.Skip()
	}
	return zap.String("error", SafeError(err))
}

// Writer adapts the logger for standard-library writers such as
// http.Server.ErrorLog. The text still passes through Zap's redaction.
func (l *Logger) Writer() io.Writer { return logWriter{logger: l} }

type logWriter struct{ logger *Logger }

func (w logWriter) Write(value []byte) (int, error) {
	if w.logger != nil {
		w.logger.Error(context.Background(), "standard library log", zap.String("detail", strings.TrimSpace(string(value))))
	}
	return len(value), nil
}

type contextKey int

const (
	requestIDKey contextKey = iota
	taskIDKey
	loggerKey
)

// NewRequestID returns a bounded, URL-safe correlation identifier.
func NewRequestID() string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))[:32]
	}
	return hex.EncodeToString(buffer)
}

// ValidRequestID accepts the bounded header alphabet used by callers.
func ValidRequestID(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.' || char == ':' {
			continue
		}
		return false
	}
	return true
}

// WithRequestID attaches a validated correlation identifier to ctx.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestIDKey, requestID)
}

// RequestID returns the correlation identifier attached to ctx.
func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	value, _ := ctx.Value(requestIDKey).(string)
	return value
}

// WithTaskID attaches a bounded task correlation identifier to ctx.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, taskIDKey, taskID)
}

// TaskID returns the task correlation identifier attached to ctx.
func TaskID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	value, _ := ctx.Value(taskIDKey).(string)
	return value
}

// WithCorrelation attaches bounded request and task identifiers. They are
// added automatically by From and by correlation fields in log messages.
func WithCorrelation(ctx context.Context, requestID, taskID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	requestID = correlationValue(requestID)
	taskID = correlationValue(taskID)
	if requestID != "" {
		ctx = WithRequestID(ctx, requestID)
	}
	if taskID != "" {
		ctx = WithTaskID(ctx, taskID)
	}
	return ctx
}

// WithTaskCorrelation preserves an existing request ID while adding a task ID.
func WithTaskCorrelation(ctx context.Context, taskID string) context.Context {
	return WithTaskID(ctx, correlationValue(taskID))
}

func correlationValue(value string) string {
	value = strings.TrimSpace(value)
	if !ValidRequestID(value) {
		return ""
	}
	return value
}

// WithLogger attaches a derived logger to ctx.
func WithLogger(ctx context.Context, logger *Logger) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, loggerKey, logger)
}

// From returns the request-scoped logger, deriving one with request_id when the
// middleware stored only the identifier.
func From(ctx context.Context) *Logger {
	base := Default()
	if ctx != nil {
		if stored, ok := ctx.Value(loggerKey).(*Logger); ok && stored != nil {
			base = stored
		}
	}
	if ctx == nil {
		return base
	}
	requestID := correlationValue(RequestID(ctx))
	taskID := correlationValue(TaskID(ctx))
	if requestID == base.requestID && taskID == base.taskID {
		return base
	}
	copy := *base
	copy.requestID = requestID
	copy.taskID = taskID
	return &copy
}

// ValueBytes returns a serialized size without exposing the value.
func ValueBytes(value any) int {
	encoded, err := json.Marshal(value)
	if err != nil {
		return 0
	}
	return len(encoded)
}

// Endpoint removes userinfo, query and fragment from a configured URL before
// it is logged. Invalid values are not echoed.
func Endpoint(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return "<invalid-endpoint>"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func hasLogField(fields []zap.Field, key string) bool {
	for _, field := range fields {
		if field.Key == key {
			return true
		}
	}
	return false
}
