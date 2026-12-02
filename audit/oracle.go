package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ResponseOracle selects an exact JSON value at an RFC 6901 JSON Pointer.
// This is an observation predicate, not proof of authorization or execution.
type ResponseOracle struct {
	Kind    string          `json:"kind"` // json_value
	Pointer string          `json:"pointer"`
	Equals  json.RawMessage `json:"equals"`
}

func pointerTokens(pointer string) ([]string, error) {
	if pointer == "" {
		return nil, nil
	}
	if !strings.HasPrefix(pointer, "/") || len(pointer) > 2048 {
		return nil, fmt.Errorf("无效 JSON Pointer")
	}
	parts := strings.Split(pointer[1:], "/")
	if len(parts) > 64 {
		return nil, fmt.Errorf("JSON Pointer 过深")
	}
	for i, p := range parts {
		var b strings.Builder
		for j := 0; j < len(p); j++ {
			if p[j] != '~' {
				b.WriteByte(p[j])
				continue
			}
			j++
			if j >= len(p) || (p[j] != '0' && p[j] != '1') {
				return nil, fmt.Errorf("无效 JSON Pointer 转义")
			}
			if p[j] == '0' {
				b.WriteByte('~')
			} else {
				b.WriteByte('/')
			}
		}
		parts[i] = b.String()
	}
	return parts, nil
}

func strictJSON(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 64 {
			return nil, fmt.Errorf("JSON 嵌套过深")
		}
		token, err := d.Token()
		if err != nil {
			return nil, err
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				m := map[string]any{}
				for d.More() {
					key, err := d.Token()
					if err != nil {
						return nil, err
					}
					s, ok := key.(string)
					if !ok {
						return nil, fmt.Errorf("无效 JSON 键")
					}
					if _, exists := m[s]; exists {
						return nil, fmt.Errorf("JSON 存在重复键")
					}
					v, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					m[s] = v
				}
				_, err := d.Token()
				return m, err
			case '[':
				a := []any{}
				for d.More() {
					v, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					a = append(a, v)
				}
				_, err := d.Token()
				return a, err
			default:
				return nil, fmt.Errorf("无效 JSON 分隔符")
			}
		}
		return token, nil
	}
	v, err := read(0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, fmt.Errorf("JSON 含尾随内容")
	}
	return v, nil
}

func validResponseOracle(p *HTTPPoC) bool {
	if p.Oracle == nil {
		return strings.TrimSpace(p.ProofContains) != ""
	}
	o := p.Oracle
	if o.Kind != "json_value" || p.ProofContains != "" || len(o.Equals) == 0 || len(o.Equals) > 16384 {
		return false
	}
	if _, err := pointerTokens(o.Pointer); err != nil {
		return false
	}
	_, err := strictJSON(o.Equals)
	return err == nil
}

func responseMatches(p *HTTPPoC, body []byte) (bool, error) {
	if p.Oracle == nil {
		return bytes.Contains(body, []byte(p.ProofContains)), nil
	}
	value, err := strictJSON(body)
	if err != nil {
		return false, err
	}
	parts, err := pointerTokens(p.Oracle.Pointer)
	if err != nil {
		return false, err
	}
	for _, key := range parts {
		switch current := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = current[key]
			if !ok {
				return false, nil
			}
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || strconv.Itoa(i) != key || i < 0 || i >= len(current) {
				return false, nil
			}
			value = current[i]
		default:
			return false, nil
		}
	}
	expected, err := strictJSON(p.Oracle.Equals)
	return err == nil && Digest(value) == Digest(expected), err
}
