package logging

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// secretQueryKeys are query names whose values are always redacted, matched
// case-insensitively and after trimming an array suffix.
var secretQueryKeys = map[string]struct{}{
	"apikey":        {},
	"api_key":       {},
	"api-key":       {},
	"key":           {},
	"token":         {},
	"access_token":  {},
	"access-token":  {},
	"password":      {},
	"passwd":        {},
	"secret":        {},
	"client_secret": {},
	"authorization": {},
	"auth":          {},
}

var inlineSecretPattern = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])((?:api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|token|secret|authorization|auth|key))\s*=\s*("[^"]*"|'[^']*'|[^\s&;,"']+)`)

// RedactURL returns the complete URL with userinfo removed, fragments dropped,
// secret query parameters replaced and any configured secret scrubbed from the
// remaining path and query. It never truncates a non-secret URL.
func RedactURL(raw string, secrets ...string) string {
	raw = sanitizeControls(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	if index := strings.IndexByte(raw, '#'); index >= 0 {
		raw = raw[:index]
	}

	schemeEnd := strings.Index(raw, "://")
	if schemeEnd >= 0 {
		authorityStart := schemeEnd + 3
		authorityEnd := len(raw)
		if index := strings.IndexAny(raw[authorityStart:], "/?"); index >= 0 {
			authorityEnd = authorityStart + index
		}
		authority := raw[authorityStart:authorityEnd]
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			authority = "[REDACTED]@" + authority[at+1:]
			raw = raw[:authorityStart] + authority + raw[authorityEnd:]
		}
	} else if at := strings.IndexByte(raw, '@'); at >= 0 {
		end := strings.IndexAny(raw, "/?")
		if end < 0 || at < end {
			raw = "[REDACTED]@" + raw[at+1:]
		}
	}

	if index := strings.IndexByte(raw, '?'); index >= 0 {
		raw = raw[:index] + "?" + redactRawQuery(raw[index+1:], secrets...)
	}
	return redactSecrets(raw, secrets...)
}

// SanitizeQuery redacts a raw query string without the leading question mark.
func SanitizeQuery(raw string, secrets ...string) string {
	return redactRawQuery(sanitizeControls(raw), secrets...)
}

func redactRawQuery(raw string, secrets ...string) string {
	if raw == "" {
		return raw
	}
	parts := strings.Split(raw, "&")
	for index, part := range parts {
		key, value, hasValue := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(key)
		if err != nil {
			decodedKey = key
		}
		if isSecretKey(decodedKey) {
			if hasValue {
				parts[index] = key + "=[REDACTED]"
			} else {
				parts[index] = key
			}
			continue
		}
		if !hasValue {
			parts[index] = key
			continue
		}
		decodedValue, err := url.QueryUnescape(value)
		if err == nil && containsSecret(decodedValue, secrets) {
			parts[index] = key + "=[REDACTED]"
			continue
		}
		parts[index] = key + "=" + redactSecrets(value, secrets...)
	}
	return strings.Join(parts, "&")
}

func isSecretKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.TrimSuffix(key, "[]")
	_, ok := secretQueryKeys[key]
	return ok
}

func containsSecret(value string, secrets []string) bool {
	for _, secret := range secrets {
		if secret != "" && strings.Contains(value, secret) {
			return true
		}
	}
	return false
}

func redactSecrets(value string, secrets ...string) string {
	ordered := make([]string, 0, len(secrets))
	seen := make(map[string]struct{}, len(secrets))
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if _, exists := seen[secret]; exists {
			continue
		}
		seen[secret] = struct{}{}
		ordered = append(ordered, secret)
	}
	sort.SliceStable(ordered, func(first, second int) bool { return len(ordered[first]) > len(ordered[second]) })
	for _, secret := range ordered {
		value = strings.ReplaceAll(value, secret, "[REDACTED]")
		if escaped := url.QueryEscape(secret); escaped != secret {
			value = strings.ReplaceAll(value, escaped, "[REDACTED]")
		}
		if escaped := url.PathEscape(secret); escaped != secret {
			value = strings.ReplaceAll(value, escaped, "[REDACTED]")
		}
	}
	return value
}

// SanitizeText makes arbitrary log text single-line and terminal-safe, then
// removes URLs, secret query values and configured secrets.
func SanitizeText(value string, secrets ...string) string {
	value = sanitizeControls(value)
	value = redactURLsInText(value, secrets...)
	value = inlineSecretPattern.ReplaceAllString(value, "$1$2=[REDACTED]")
	return redactSecrets(value, secrets...)
}

func redactURLsInText(value string, secrets ...string) string {
	lower := strings.ToLower(value)
	var builder strings.Builder
	for {
		index := strings.Index(lower, "http://")
		secure := strings.Index(lower, "https://")
		if index < 0 || (secure >= 0 && secure < index) {
			index = secure
		}
		if index < 0 {
			builder.WriteString(value)
			break
		}
		builder.WriteString(value[:index])
		end := index
		for end < len(value) && !strings.ContainsRune(" \t\r\n\"'<>", rune(value[end])) {
			end++
		}
		builder.WriteString(RedactURL(value[index:end], secrets...))
		value = value[end:]
		lower = strings.ToLower(value)
	}
	return builder.String()
}

func sanitizeControls(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	for index := 0; index < len(value); {
		char := value[index]
		if char == 0x1b {
			index++
			if index < len(value) && value[index] == '[' {
				index++
				for index < len(value) && (value[index] < 0x40 || value[index] > 0x7e) {
					index++
				}
				if index < len(value) {
					index++
				}
			} else if index < len(value) && value[index] == ']' {
				index++
				for index < len(value) && value[index] != 0x07 && value[index] != 0x1b {
					index++
				}
				if index < len(value) {
					index++
				}
			}
			continue
		}
		switch {
		case char == '\n':
			builder.WriteString("\\n")
		case char == '\r':
			builder.WriteString("\\r")
		case char == '\t':
			builder.WriteString("\\t")
		case char < 0x20 || char == 0x7f:
			fmt.Fprintf(&builder, "\\x%02x", char)
		default:
			builder.WriteByte(char)
		}
		index++
	}
	return builder.String()
}

// SafeError returns a log-safe description of err while never copying a raw
// request URL, response body, DSN or configured secret into the result.
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	return SanitizeText(safeErrorText(err, 0))
}

func safeErrorText(err error, depth int) string {
	if err == nil {
		return ""
	}
	if depth > 8 {
		return "error chain too deep"
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "request canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "request timed out"
	}
	var urlError *url.Error
	if errors.As(err, &urlError) {
		operation := strings.TrimSpace(urlError.Op)
		if operation == "" {
			operation = "transport"
		}
		return operation + " failed: " + safeErrorText(urlError.Err, depth+1)
	}
	return err.Error()
}
