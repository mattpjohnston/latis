// Package mcp implements a thin, pure-Go stdio JSON-RPC 2.0 MCP server exposing
// read-only inspection and immutable-tree verification tools with zero external dependencies.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	// ProtocolVersion is the MCP protocol version advertised during initialize.
	ProtocolVersion = "2025-03-26"
	// DefaultMaxRequestBytes bounds incoming JSON-RPC request line length.
	DefaultMaxRequestBytes = 4 * 1024 * 1024
	// DefaultMaxResponseBytes bounds serialized tool result payload size.
	DefaultMaxResponseBytes = 256 * 1024
	// MinResponseBytes is the smallest supported serialized tool response limit.
	MinResponseBytes = 64

	rpcErrParseError     = -32700
	rpcErrInvalidRequest = -32600
	rpcErrMethodNotFound = -32601
	rpcErrInvalidParams  = -32602
)

// Config configures an MCP stdio server bound to a single repository root.
type Config struct {
	RepoRoot         string
	Policy           policy.Policy
	Pack             model.PackID
	Version          string
	AllowExec        bool
	AllowProbe       bool
	MaxRequestBytes  int
	MaxResponseBytes int
}

// Server serves newline-delimited JSON-RPC 2.0 MCP requests over io.Reader/io.Writer.
type Server struct {
	cfg Config
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type toolTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content []toolTextContent `json:"content"`
	IsError bool              `json:"isError,omitempty"`
}

// NewServer validates cfg and returns a Server confined to cfg.RepoRoot.
func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.RepoRoot) == "" {
		cfg.RepoRoot = "."
	}
	absRepo, err := filepath.Abs(cfg.RepoRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve repo root: %w", err)
	}
	cfg.RepoRoot = absRepo

	if cfg.Pack != "" && !cfg.Pack.IsValid() {
		return nil, fmt.Errorf("invalid pack %q", cfg.Pack)
	}
	if cfg.Policy.Profile == "" {
		pol, polErr := policy.Default("")
		if polErr != nil {
			return nil, polErr
		}
		cfg.Policy = pol
	}
	if cfg.Pack != "" {
		cfg.Policy.Pack = cfg.Pack
	} else if cfg.Policy.Pack == "" {
		cfg.Policy.Pack = model.PackPQC
	}
	if cfg.Policy.Pack != "" && !cfg.Policy.Pack.IsValid() {
		return nil, fmt.Errorf("invalid policy pack %q", cfg.Policy.Pack)
	}
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = "0.1.0-dev"
	}
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if cfg.MaxResponseBytes == 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	} else if cfg.MaxResponseBytes < MinResponseBytes {
		return nil, fmt.Errorf("invalid MaxResponseBytes %d (minimum supported: %d)", cfg.MaxResponseBytes, MinResponseBytes)
	}
	return &Server{cfg: cfg}, nil
}

// Serve processes newline-delimited JSON-RPC 2.0 requests from r and writes responses to w until EOF or ctx cancellation.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	if r == nil || w == nil {
		return errors.New("mcp reader and writer are required")
	}
	br := bufio.NewReaderSize(r, min(s.cfg.MaxRequestBytes+1, 64*1024))
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, tooLong, readErr := readBoundedLine(br, s.cfg.MaxRequestBytes)
		if tooLong {
			if writeErr := writeRPCResponse(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error: &rpcError{
					Code:    rpcErrInvalidRequest,
					Message: fmt.Sprintf("request exceeded max size of %d bytes", s.cfg.MaxRequestBytes),
				},
			}); writeErr != nil {
				return writeErr
			}
			continue
		}
		if len(bytes.TrimSpace(line)) > 0 {
			if resp, hasReply := s.handleRawLine(ctx, line); hasReply {
				if writeErr := writeRPCResponse(w, resp); writeErr != nil {
					return writeErr
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func readBoundedLine(br *bufio.Reader, limit int) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		frag, isPrefix, readErr := br.ReadLine()
		if !tooLong {
			if len(buf)+len(frag) > limit {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, frag...)
			}
		}
		if !isPrefix || readErr != nil {
			return buf, tooLong, readErr
		}
	}
}

func writeRPCResponse(w io.Writer, resp any) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func (s *Server) handleRawLine(ctx context.Context, raw []byte) (any, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	// First check raw JSON syntax strictly so type mismatches return -32600 instead of -32700.
	var syntaxCheck json.RawMessage
	if err := json.Unmarshal(trimmed, &syntaxCheck); err != nil {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: rpcErrParseError, Message: "invalid JSON: " + err.Error()},
		}, true
	}

	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: rpcErrInvalidRequest, Message: "invalid JSON-RPC batch"},
			}, true
		}
		if len(batch) == 0 {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: rpcErrInvalidRequest, Message: "empty JSON-RPC batch"},
			}, true
		}
		replies := make([]rpcResponse, 0, len(batch))
		for _, item := range batch {
			if resp, hasReply := s.handleSingleValue(ctx, item); hasReply {
				replies = append(replies, resp)
			}
		}
		if len(replies) == 0 {
			return nil, false
		}
		return replies, true
	}

	resp, hasReply := s.handleSingleValue(ctx, trimmed)
	if !hasReply {
		return nil, false
	}
	return resp, true
}

func isValidRPCID(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return false
	}
	if bytes.Equal(t, []byte("null")) {
		return true
	}
	if t[0] == '"' {
		var s string
		return json.Unmarshal(t, &s) == nil
	}
	if t[0] == '-' || (t[0] >= '0' && t[0] <= '9') {
		var n json.Number
		return json.Unmarshal(t, &n) == nil
	}
	return false
}

func (s *Server) handleSingleValue(ctx context.Context, raw []byte) (rpcResponse, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: rpcErrInvalidRequest, Message: "expected jsonrpc 2.0 request object"},
		}, true
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: rpcErrInvalidRequest, Message: "expected jsonrpc 2.0 request object"},
		}, true
	}

	rawID, hasID := fields["id"]
	id := json.RawMessage("null")
	if hasID {
		if !isValidRPCID(rawID) {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: rpcErrInvalidRequest, Message: "invalid jsonrpc id (expected string, number, or null)"},
			}, true
		}
		id = bytes.TrimSpace(rawID)
	}

	var versionStr string
	if rawVer, ok := fields["jsonrpc"]; !ok || json.Unmarshal(rawVer, &versionStr) != nil || versionStr != "2.0" {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: rpcErrInvalidRequest, Message: "expected jsonrpc \"2.0\""},
		}, true
	}

	var method string
	if rawMethod, ok := fields["method"]; !ok || json.Unmarshal(rawMethod, &method) != nil || strings.TrimSpace(method) == "" {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: rpcErrInvalidRequest, Message: "expected non-empty string method"},
		}, true
	}

	var params json.RawMessage
	if rawParams, ok := fields["params"]; ok {
		pt := bytes.TrimSpace(rawParams)
		if len(pt) == 0 || (pt[0] != '{' && pt[0] != '[') {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: rpcErrInvalidParams, Message: "expected params object or array"},
			}, true
		}
		params = pt
	}

	// Per JSON-RPC 2.0, any valid request with an absent "id" member is a notification and gets no reply.
	if !hasID {
		return rpcResponse{}, false
	}

	switch method {
	case "initialize":
		execMode := "passive"
		if s.cfg.AllowExec {
			execMode = "exec_enabled"
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":           "latis",
					"version":        s.cfg.Version,
					"execution_mode": execMode,
					"probe_enabled":  s.cfg.AllowProbe || s.cfg.AllowExec,
				},
			},
		}, true
	case "ping":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]any{},
		}, true
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"tools": s.toolDefinitions(),
			},
		}, true
	case "tools/call":
		var callParams toolCallParams
		if err := json.Unmarshal(params, &callParams); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: rpcErrInvalidParams, Message: "invalid tools/call params: " + err.Error()},
			}, true
		}
		res := s.callTool(ctx, callParams)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  res,
		}, true
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: rpcErrMethodNotFound, Message: fmt.Sprintf("unknown method %q", method)},
		}, true
	}
}
