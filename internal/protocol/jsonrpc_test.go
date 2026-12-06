package protocol

import (
	"encoding/json"
	"testing"
)

func TestDecodeAndEncodeMessageTypes(t *testing.T) {
	tests := []struct {
		name           string
		raw            string
		wantReq        bool
		wantNotif      bool
		wantResp       bool
		wantIDKey      string
		wantMethod     string
	}{
		{
			name:       "integer id request",
			raw:        `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
			wantReq:    true,
			wantIDKey:  "1",
			wantMethod: MethodToolsList,
		},
		{
			name:       "string id request",
			raw:        `{"jsonrpc":"2.0","id":"req-42","method":"tools/call","params":{"name":"echo"}}`,
			wantReq:    true,
			wantIDKey:  `"req-42"`,
			wantMethod: MethodToolsCall,
		},
		{
			name:       "notification without id",
			raw:        `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			wantNotif:  true,
			wantIDKey:  "",
			wantMethod: MethodNotificationsInitialized,
		},
		{
			name:      "success response",
			raw:       `{"jsonrpc":"2.0","id":7,"result":{"tools":[]}}`,
			wantResp:  true,
			wantIDKey: "7",
		},
		{
			name:      "error response",
			raw:       `{"jsonrpc":"2.0","id":"abc","error":{"code":-32001,"message":"denied"}}`,
			wantResp:  true,
			wantIDKey: `"abc"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := DecodeMessage([]byte(tc.raw))
			if err != nil {
				t.Fatalf("DecodeMessage failed: %v", err)
			}
			if msg.IsRequest() != tc.wantReq {
				t.Errorf("IsRequest() = %v, want %v", msg.IsRequest(), tc.wantReq)
			}
			if msg.IsNotification() != tc.wantNotif {
				t.Errorf("IsNotification() = %v, want %v", msg.IsNotification(), tc.wantNotif)
			}
			if msg.IsResponse() != tc.wantResp {
				t.Errorf("IsResponse() = %v, want %v", msg.IsResponse(), tc.wantResp)
			}
			if msg.IDKey() != tc.wantIDKey {
				t.Errorf("IDKey() = %q, want %q", msg.IDKey(), tc.wantIDKey)
			}
			if msg.Method != tc.wantMethod {
				t.Errorf("Method = %q, want %q", msg.Method, tc.wantMethod)
			}

			encoded, err := EncodeMessage(msg)
			if err != nil {
				t.Fatalf("EncodeMessage failed: %v", err)
			}
			redecoded, err := DecodeMessage(encoded)
			if err != nil {
				t.Fatalf("re-decode failed: %v", err)
			}
			if redecoded.IDKey() != tc.wantIDKey || redecoded.Method != tc.wantMethod {
				t.Errorf("round-trip mismatch: got id=%q method=%q", redecoded.IDKey(), redecoded.Method)
			}
		})
	}
}

func TestCanonicalJSONKeyOrderingAndHTML(t *testing.T) {
	a := json.RawMessage(`{
		"z": [3, 1, 2],
		"a": {"d": "<IMPORTANT>", "b": 42, "c": true},
		"m": "a&b"
	}`)
	b := json.RawMessage(`{"m":"a&b","a":{"c":true,"b":42,"d":"<IMPORTANT>"},"z":[3,1,2]}`)

	ca, err := CanonicalJSON(a)
	if err != nil {
		t.Fatalf("CanonicalJSON(a) failed: %v", err)
	}
	cb, err := CanonicalJSON(b)
	if err != nil {
		t.Fatalf("CanonicalJSON(b) failed: %v", err)
	}
	if string(ca) != string(cb) {
		t.Fatalf("canonical forms differ:\na=%s\nb=%s", ca, cb)
	}
	want := `{"a":{"b":42,"c":true,"d":"<IMPORTANT>"},"m":"a&b","z":[3,1,2]}`
	if string(ca) != want {
		t.Fatalf("got %s, want %s", ca, want)
	}

	nilCanon, err := CanonicalJSON(nil)
	if err != nil || string(nilCanon) != "null" {
		t.Fatalf("CanonicalJSON(nil) = %q, %v", nilCanon, err)
	}
}

func TestNewErrorResponseAndMCPModels(t *testing.T) {
	errResp := NewErrorResponse(json.RawMessage(`"req-1"`), ErrCodeLockViolation, "hash mismatch", map[string]string{"tool": "read"})
	encoded, err := EncodeMessage(errResp)
	if err != nil {
		t.Fatalf("EncodeMessage error response: %v", err)
	}
	decoded, err := DecodeMessage(encoded)
	if err != nil {
		t.Fatalf("DecodeMessage error response: %v", err)
	}
	if decoded.Error == nil || decoded.Error.Code != ErrCodeLockViolation {
		t.Fatalf("unexpected error payload: %+v", decoded.Error)
	}

	rawList := `{"tools":[{"name":"echo","description":"Echo input","inputSchema":{"type":"object","properties":{"text":{"type":"string"}}}}]}`
	var listRes ToolsListResult
	if err := json.Unmarshal([]byte(rawList), &listRes); err != nil {
		t.Fatalf("unmarshal ToolsListResult: %v", err)
	}
	if len(listRes.Tools) != 1 || listRes.Tools[0].Name != "echo" {
		t.Fatalf("unexpected ToolsListResult: %+v", listRes)
	}
}

func TestToolCallParamsPreservesMeta(t *testing.T) {
	raw := []byte(`{"name":"read_file","arguments":{"path":"./a.txt"},"_meta":{"progressToken":"tok-42","caller":"agent"}}`)
	var params ToolCallParams
	if err := json.Unmarshal(raw, &params); err != nil {
		t.Fatalf("unmarshal ToolCallParams: %v", err)
	}
	if params.Name != "read_file" {
		t.Fatalf("name = %q, want read_file", params.Name)
	}
	if len(params.Meta) == 0 {
		t.Fatalf("expected _meta preserved, got empty")
	}
	out, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal ToolCallParams: %v", err)
	}
	var roundTrip map[string]json.RawMessage
	if err := json.Unmarshal(out, &roundTrip); err != nil {
		t.Fatalf("unmarshal round-trip: %v", err)
	}
	if _, ok := roundTrip["_meta"]; !ok {
		t.Fatalf("expected _meta key after re-marshaling, got %s", string(out))
	}
	canonWant, _ := CanonicalJSON(json.RawMessage(`{"caller":"agent","progressToken":"tok-42"}`))
	canonGot, _ := CanonicalJSON(roundTrip["_meta"])
	if string(canonGot) != string(canonWant) {
		t.Fatalf("_meta mismatch: got %s, want %s", canonGot, canonWant)
	}

	noMetaOut, err := json.Marshal(ToolCallParams{Name: "ping"})
	if err != nil {
		t.Fatalf("marshal without _meta: %v", err)
	}
	if string(noMetaOut) != `{"name":"ping"}` {
		t.Fatalf("expected omitted _meta, got %s", string(noMetaOut))
	}
}
