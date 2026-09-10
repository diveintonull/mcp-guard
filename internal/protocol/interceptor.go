package protocol

import (
	"context"
	"time"
)

// RequestContext carries metadata for an inbound MCP JSON-RPC message.
type RequestContext struct {
	SessionID  string
	Server     string
	Method     string
	Message    *Message
	ReceivedAt time.Time
	Metadata   map[string]any
}

// ResponseContext carries metadata for an outbound MCP JSON-RPC response.
type ResponseContext struct {
	SessionID        string
	Server           string
	Method           string
	Request          *Message
	Response         *Message
	UpstreamDuration time.Duration
	ReceivedAt       time.Time
	GatewayOverhead  time.Duration
	Metadata         map[string]any
}

// Interceptor inspects or transforms MCP requests and responses inside a proxy.
type Interceptor interface {
	// OnRequest inspects an inbound request or notification.
	// Returning a non-nil Message short-circuits upstream forwarding and sends that response to the client.
	OnRequest(ctx context.Context, reqCtx *RequestContext) (*Message, error)

	// OnResponse inspects an upstream response.
	// Returning a non-nil Message overrides the response forwarded to the client.
	OnResponse(ctx context.Context, respCtx *ResponseContext) (*Message, error)
}

// BlockObserver is an optional extension interface for interceptors (such as trace recorders)
// that wish to observe requests short-circuited by an earlier interceptor in ChainInterceptor.
type BlockObserver interface {
	OnBlocked(ctx context.Context, reqCtx *RequestContext, blockResp *Message, overhead time.Duration)
}

// NoopInterceptor passes all traffic through unchanged.
type NoopInterceptor struct{}

// OnRequest implements Interceptor.
func (NoopInterceptor) OnRequest(_ context.Context, _ *RequestContext) (*Message, error) {
	return nil, nil
}

// OnResponse implements Interceptor.
func (NoopInterceptor) OnResponse(_ context.Context, _ *ResponseContext) (*Message, error) {
	return nil, nil
}

// ChainInterceptor executes a sequence of interceptors in order.
type ChainInterceptor struct {
	Interceptors []Interceptor
}

// NewChainInterceptor constructs a ChainInterceptor filtering out nil entries.
func NewChainInterceptor(interceptors ...Interceptor) *ChainInterceptor {
	filtered := make([]Interceptor, 0, len(interceptors))
	for _, ic := range interceptors {
		if ic != nil {
			filtered = append(filtered, ic)
		}
	}
	return &ChainInterceptor{Interceptors: filtered}
}

// OnRequest runs interceptors in forward order and stops at the first block response or error.
func (c *ChainInterceptor) OnRequest(ctx context.Context, reqCtx *RequestContext) (*Message, error) {
	if c == nil {
		return nil, nil
	}
	if reqCtx.Metadata == nil {
		reqCtx.Metadata = make(map[string]any)
	}
	start := time.Now()
	for i, ic := range c.Interceptors {
		blockResp, err := ic.OnRequest(ctx, reqCtx)
		if err != nil {
			errResp := NewErrorResponse(reqCtx.Message.ID, ErrCodeInternalError, err.Error(), nil)
			c.notifyBlocked(ctx, i, reqCtx, errResp, time.Since(start))
			return nil, err
		}
		if blockResp != nil {
			c.notifyBlocked(ctx, i, reqCtx, blockResp, time.Since(start))
			return blockResp, nil
		}
	}
	reqCtx.Metadata["req_overhead"] = time.Since(start)
	return nil, nil
}

func (c *ChainInterceptor) notifyBlocked(ctx context.Context, stoppedAt int, reqCtx *RequestContext, blockResp *Message, overhead time.Duration) {
	for j, ic := range c.Interceptors {
		if j == stoppedAt {
			continue
		}
		if obs, ok := ic.(BlockObserver); ok {
			obs.OnBlocked(ctx, reqCtx, blockResp, overhead)
		}
	}
}

// OnResponse runs interceptors in forward order, propagating any response mutation.
func (c *ChainInterceptor) OnResponse(ctx context.Context, respCtx *ResponseContext) (*Message, error) {
	if c == nil {
		return nil, nil
	}
	if respCtx.Metadata == nil {
		respCtx.Metadata = make(map[string]any)
	}
	start := time.Now()
	current := respCtx.Response
	overridden := false
	for _, ic := range c.Interceptors {
		respCtx.Response = current
		override, err := ic.OnResponse(ctx, respCtx)
		if err != nil {
			return nil, err
		}
		if override != nil {
			current = override
			overridden = true
		}
	}
	respCtx.GatewayOverhead += time.Since(start)
	if overridden {
		return current, nil
	}
	return nil, nil
}
