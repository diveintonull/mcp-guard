package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

const JSONRPCVersion = "2.0"

// Standard MCP JSON-RPC methods intercepted or inspected by mcp-guard.
const (
	MethodInitialize               = "initialize"
	MethodNotificationsInitialized = "notifications/initialized"
	MethodToolsList                = "tools/list"
	MethodToolsCall                = "tools/call"
	MethodResourcesRead            = "resources/read"
	MethodPromptsGet               = "prompts/get"
	MethodSamplingCreate           = "sampling/createMessage"
)

// Standard JSON-RPC 2.0 and mcp-guard security gateway error codes.
const (
	ErrCodeParseError     = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeMethodNotFound = -32601
	ErrCodeInvalidParams  = -32602
	ErrCodeInternalError  = -32603

	ErrCodePolicyDenied   = -32001
	ErrCodeLockViolation  = -32002
	ErrCodePoisonDetected = -32003
	ErrCodeHITLDenied     = -32004
	ErrCodeHITLTimeout    = -32005
)

// Message models a JSON-RPC 2.0 request, notification, or response.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// Error implements the error interface.
func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

// IsRequest returns true when the message is a JSON-RPC request expecting a response.
func (m *Message) IsRequest() bool {
	return m != nil && m.Method != "" && len(bytes.TrimSpace(m.ID)) > 0 && string(bytes.TrimSpace(m.ID)) != "null"
}

// IsNotification returns true when the message has a method but no request ID.
func (m *Message) IsNotification() bool {
	if m == nil || m.Method == "" {
		return false
	}
	trimmed := bytes.TrimSpace(m.ID)
	return len(trimmed) == 0 || string(trimmed) == "null"
}

// IsResponse returns true when the message carries a result or error without a method.
func (m *Message) IsResponse() bool {
	return m != nil && m.Method == "" && (len(bytes.TrimSpace(m.Result)) > 0 || m.Error != nil)
}

// IDKey returns a canonical string key for correlating request and response IDs.
func (m *Message) IDKey() string {
	if m == nil {
		return ""
	}
	trimmed := bytes.TrimSpace(m.ID)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return ""
	}
	canon, err := CanonicalJSON(trimmed)
	if err != nil {
		return string(trimmed)
	}
	return string(canon)
}

// Clone returns a deep copy of the Message so interceptors can mutate safely.
func (m *Message) Clone() *Message {
	if m == nil {
		return nil
	}
	cp := *m
	if m.ID != nil {
		cp.ID = append(json.RawMessage(nil), m.ID...)
	}
	if m.Params != nil {
		cp.Params = append(json.RawMessage(nil), m.Params...)
	}
	if m.Result != nil {
		cp.Result = append(json.RawMessage(nil), m.Result...)
	}
	if m.Error != nil {
		errCp := *m.Error
		cp.Error = &errCp
	}
	return &cp
}

// DecodeMessage parses a single JSON-RPC 2.0 message from raw bytes.
func DecodeMessage(data []byte) (*Message, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty json-rpc message")
	}
	var msg Message
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&msg); err != nil {
		return nil, fmt.Errorf("decode json-rpc message: %w", err)
	}
	// Reject trailing garbage after the first JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing data after json-rpc message")
	}
	if msg.JSONRPC == "" {
		msg.JSONRPC = JSONRPCVersion
	} else if msg.JSONRPC != JSONRPCVersion {
		return nil, fmt.Errorf("unsupported jsonrpc version: %q", msg.JSONRPC)
	}
	if msg.Method == "" && len(bytes.TrimSpace(msg.Result)) == 0 && msg.Error == nil {
		return nil, errors.New("json-rpc message missing method, result, or error")
	}
	return &msg, nil
}

// DecodeBatchOrSingle parses either a single JSON-RPC 2.0 object or a JSON-RPC 2.0 batch array.
// Returns (messages, isBatch, error).
func DecodeBatchOrSingle(data []byte) ([]*Message, bool, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false, errors.New("empty json-rpc message")
	}
	if trimmed[0] == '[' {
		var rawItems []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			return nil, true, fmt.Errorf("decode json-rpc batch: %w", err)
		}
		if len(rawItems) == 0 {
			return nil, true, errors.New("empty json-rpc batch array")
		}
		msgs := make([]*Message, 0, len(rawItems))
		for i, item := range rawItems {
			m, err := DecodeMessage(item)
			if err != nil {
				return nil, true, fmt.Errorf("batch item %d: %w", i, err)
			}
			msgs = append(msgs, m)
		}
		return msgs, true, nil
	}
	msg, err := DecodeMessage(trimmed)
	if err != nil {
		return nil, false, err
	}
	return []*Message{msg}, false, nil
}

// EncodeBatch serializes a slice of JSON-RPC 2.0 responses into a JSON array.
func EncodeBatch(msgs []*Message) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, m := range msgs {
		if i > 0 {
			buf.WriteByte(',')
		}
		b, err := EncodeMessage(m)
		if err != nil {
			return nil, err
		}
		buf.Write(b)
	}
	buf.WriteByte(']')
	return buf.Bytes(), nil
}

var encodeBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 512))
	},
}

// EncodeMessage serializes a JSON-RPC 2.0 message without HTML escaping or trailing newline.
func EncodeMessage(msg *Message) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("cannot encode nil json-rpc message")
	}
	cp := *msg
	if cp.JSONRPC == "" {
		cp.JSONRPC = JSONRPCVersion
	}
	buf := encodeBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&cp); err != nil {
		encodeBufPool.Put(buf)
		return nil, fmt.Errorf("encode json-rpc message: %w", err)
	}
	trimmed := bytes.TrimRight(buf.Bytes(), "\n")
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	encodeBufPool.Put(buf)
	return out, nil
}

// NewErrorResponse constructs a JSON-RPC 2.0 error response bound to id.
func NewErrorResponse(id json.RawMessage, code int, msg string, data any) *Message {
	var clonedID json.RawMessage
	if len(bytes.TrimSpace(id)) > 0 {
		clonedID = append(json.RawMessage(nil), bytes.TrimSpace(id)...)
	} else {
		clonedID = json.RawMessage("null")
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      clonedID,
		Error: &RPCError{
			Code:    code,
			Message: msg,
			Data:    data,
		},
	}
}

// NewResultResponse constructs a JSON-RPC 2.0 success response bound to id.
func NewResultResponse(id json.RawMessage, result any) (*Message, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("marshal json-rpc result: %w", err)
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      append(json.RawMessage(nil), bytes.TrimSpace(id)...),
		Result:  raw,
	}, nil
}

// Tool describes an MCP tool definition returned by tools/list.
type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// ToolsListResult models the result payload of MCP tools/list.
type ToolsListResult struct {
	Tools      []Tool `json:"tools"`
	NextCursor string `json:"nextCursor,omitempty"`
}

// ToolCallParams models the params payload of MCP tools/call.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
}

// ResourceReadParams models the params payload of MCP resources/read.
type ResourceReadParams struct {
	URI string `json:"uri"`
}

// PromptGetParams models the params payload of MCP prompts/get.
type PromptGetParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// ToolCallResult models the result payload of MCP tools/call.
type ToolCallResult struct {
	Content           []json.RawMessage `json:"content"`
	IsError           bool              `json:"isError,omitempty"`
	StructuredContent json.RawMessage   `json:"structuredContent,omitempty"`
}

// CanonicalJSON converts arbitrary JSON into a deterministic compact UTF-8 representation
// with object keys recursively sorted in lexicographical order and HTML characters unescaped.
func CanonicalJSON(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []byte("null"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("canonicalize json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("canonicalize json: unexpected trailing data")
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(val.String())
	case string:
		writeJSONString(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		enc := json.NewEncoder(buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(val); err != nil {
			return err
		}
		// Encoder.Encode appends a newline; trim it.
		b := buf.Bytes()
		if len(b) > 0 && b[len(b)-1] == '\n' {
			buf.Truncate(len(b) - 1)
		}
	}
	return nil
}

func writeJSONString(buf *bytes.Buffer, s string) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	buf.WriteString(strings.TrimRight(tmp.String(), "\n"))
}
