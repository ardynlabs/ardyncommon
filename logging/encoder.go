package logging

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap/buffer"
	"go.uber.org/zap/zapcore"
)

const (
	ansiReset              = "\x1b[0m"
	urlColor               = "\x1b[38;2;135;206;250m"
	consoleTimestampLayout = "2006-01-02T15:04:05.000Z07:00"
)

var consoleBufferPool = buffer.NewPool()

// consoleEncoder writes one line per entry with exactly four tab-separated
// columns: UTC RFC3339 time with milliseconds, file:line padded with spaces to
// the timestamp width, level and one message. Zap's standard console encoder
// places level ahead of caller and appends every field as another column, so
// this small encoder exists to keep the agreed order and fold context into the
// message column.
type consoleEncoder struct {
	color  bool
	fields []zapcore.Field
}

func newConsoleEncoder(color bool) zapcore.Encoder {
	return &consoleEncoder{color: color}
}

func (e *consoleEncoder) Clone() zapcore.Encoder {
	clone := &consoleEncoder{color: e.color, fields: make([]zapcore.Field, len(e.fields))}
	copy(clone.fields, e.fields)
	return clone
}

func (e *consoleEncoder) EncodeEntry(entry zapcore.Entry, fields []zapcore.Field) (*buffer.Buffer, error) {
	line := consoleBufferPool.Get()
	timestamp := entry.Time.UTC().Format(consoleTimestampLayout)
	line.AppendString(timestamp)
	line.AppendByte('\t')
	caller := ""
	if entry.Caller.Defined {
		caller = fmt.Sprintf("%s:%d", filepath.Base(entry.Caller.File), entry.Caller.Line)
	}
	line.AppendString(caller)
	if padding := len(timestamp) - len(caller); padding > 0 {
		line.AppendString(strings.Repeat(" ", padding))
	}
	line.AppendByte('\t')
	level := levelName(entry.Level)
	if e.color {
		line.AppendString(levelColor(entry.Level))
		line.AppendString(level)
		line.AppendString(ansiReset)
	} else {
		line.AppendString(level)
	}
	line.AppendByte('\t')
	message := SanitizeText(entry.Message)
	line.AppendString(message)
	hasContent := message != ""
	hasContent = appendConsoleFields(line, e.fields, e.color, hasContent)
	appendConsoleFields(line, fields, e.color, hasContent)
	line.AppendByte('\n')
	return line, nil
}

func levelName(level zapcore.Level) string {
	switch level {
	case zapcore.DebugLevel:
		return "debug"
	case zapcore.InfoLevel:
		return "info"
	case zapcore.WarnLevel:
		return "warn"
	case zapcore.ErrorLevel:
		return "error"
	case zapcore.DPanicLevel:
		return "dpanic"
	case zapcore.PanicLevel:
		return "panic"
	case zapcore.FatalLevel:
		return "fatal"
	default:
		return level.String()
	}
}

func levelColor(level zapcore.Level) string {
	switch level {
	case zapcore.DebugLevel:
		return "\x1b[38;5;141m"
	case zapcore.InfoLevel:
		return "\x1b[32m"
	case zapcore.WarnLevel:
		return "\x1b[33m"
	default:
		return "\x1b[31;1m"
	}
}

// appendConsoleFields folds context into the message column. It reports whether
// the message already has content so the first field can be separated with
// exactly one space.
func appendConsoleFields(line *buffer.Buffer, fields []zapcore.Field, color, hasContent bool) bool {
	for _, field := range fields {
		if field.Type == zapcore.SkipType || field.Key == "" {
			continue
		}
		key := SanitizeText(field.Key)
		appendConsoleField(line, key, field, color, hasContent)
		hasContent = true
	}
	return hasContent
}

func appendConsoleField(line *buffer.Buffer, key string, field zapcore.Field, color, separated bool) {
	if field.Key == "" || field.Type == zapcore.SkipType {
		return
	}
	if separated {
		line.AppendByte(' ')
	}
	line.AppendString(key)
	line.AppendByte('=')
	value := fieldValue(field)
	if color && (field.Key == "url" || looksLikeURL(value)) {
		line.AppendString(urlColor)
		line.AppendString(value)
		line.AppendString(ansiReset)
		return
	}
	line.AppendString(value)
}

func fieldValue(field zapcore.Field) string {
	switch field.Type {
	case zapcore.StringType:
		return SanitizeText(field.String)
	case zapcore.BoolType:
		return fmt.Sprintf("%t", field.Integer != 0)
	case zapcore.Int64Type, zapcore.Int32Type, zapcore.Int16Type, zapcore.Int8Type:
		return fmt.Sprintf("%d", field.Integer)
	case zapcore.Uint64Type, zapcore.Uint32Type, zapcore.Uint16Type, zapcore.Uint8Type, zapcore.UintptrType:
		return fmt.Sprintf("%d", uint64(field.Integer))
	case zapcore.Float64Type:
		return fmt.Sprintf("%g", math.Float64frombits(uint64(field.Integer)))
	case zapcore.DurationType:
		return time.Duration(field.Integer).String()
	case zapcore.TimeType:
		value := time.Unix(0, field.Integer)
		if field.Interface != nil {
			if location, ok := field.Interface.(*time.Location); ok {
				value = value.In(location)
			}
		}
		return value.UTC().Format(time.RFC3339Nano)
	case zapcore.ErrorType:
		if err, ok := field.Interface.(error); ok {
			return SafeError(err)
		}
		return SanitizeText(fmt.Sprint(field.Interface))
	case zapcore.StringerType:
		return SanitizeText(fmt.Sprint(field.Interface))
	default:
		if field.Interface == nil {
			return ""
		}
		return SanitizeText(fmt.Sprint(field.Interface))
	}
}

func looksLikeURL(value string) bool {
	lower := strings.ToLower(value)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// ObjectEncoder methods collect fields; the console encoder renders them inline
// in the message column.
func (e *consoleEncoder) AddArray(key string, value zapcore.ArrayMarshaler) error {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.ArrayMarshalerType, Interface: value})
	return nil
}

func (e *consoleEncoder) AddObject(key string, value zapcore.ObjectMarshaler) error {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.ObjectMarshalerType, Interface: value})
	return nil
}

func (e *consoleEncoder) AddBinary(key string, value []byte) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.BinaryType, Interface: value})
}

func (e *consoleEncoder) AddByteString(key string, value []byte) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.ByteStringType, Interface: value})
}

func (e *consoleEncoder) AddBool(key string, value bool) {
	integer := int64(0)
	if value {
		integer = 1
	}
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.BoolType, Integer: integer})
}

func (e *consoleEncoder) AddComplex128(key string, value complex128) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.Complex128Type, Interface: value})
}

func (e *consoleEncoder) AddComplex64(key string, value complex64) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.Complex64Type, Interface: value})
}

func (e *consoleEncoder) AddDuration(key string, value time.Duration) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.DurationType, Integer: int64(value)})
}

func (e *consoleEncoder) AddFloat64(key string, value float64) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.Float64Type, Integer: int64(math.Float64bits(value))})
}

func (e *consoleEncoder) AddFloat32(key string, value float32) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.Float64Type, Integer: int64(math.Float64bits(float64(value)))})
}

func (e *consoleEncoder) AddInt(key string, value int) { e.AddInt64(key, int64(value)) }
func (e *consoleEncoder) AddInt64(key string, value int64) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.Int64Type, Integer: value})
}
func (e *consoleEncoder) AddInt32(key string, value int32) { e.AddInt64(key, int64(value)) }
func (e *consoleEncoder) AddInt16(key string, value int16) { e.AddInt64(key, int64(value)) }
func (e *consoleEncoder) AddInt8(key string, value int8)   { e.AddInt64(key, int64(value)) }
func (e *consoleEncoder) AddUint(key string, value uint)   { e.AddUint64(key, uint64(value)) }
func (e *consoleEncoder) AddUint64(key string, value uint64) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.Uint64Type, Integer: int64(value)})
}
func (e *consoleEncoder) AddUint32(key string, value uint32) { e.AddUint64(key, uint64(value)) }
func (e *consoleEncoder) AddUint16(key string, value uint16) { e.AddUint64(key, uint64(value)) }
func (e *consoleEncoder) AddUint8(key string, value uint8)   { e.AddUint64(key, uint64(value)) }
func (e *consoleEncoder) AddUintptr(key string, value uintptr) {
	e.AddUint64(key, uint64(value))
}
func (e *consoleEncoder) AddString(key, value string) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.StringType, String: value})
}
func (e *consoleEncoder) AddTime(key string, value time.Time) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.TimeType, Integer: value.UnixNano(), Interface: value.Location()})
}
func (e *consoleEncoder) AddReflected(key string, value interface{}) error {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.ReflectType, Interface: value})
	return nil
}
func (e *consoleEncoder) OpenNamespace(key string) {
	e.fields = append(e.fields, zapcore.Field{Key: key, Type: zapcore.NamespaceType})
}
