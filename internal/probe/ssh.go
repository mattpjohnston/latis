package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/policy"
)

// SSHProbeResult captures RFC 4253 SSH_MSG_KEXINIT wire negotiation offers.
type SSHProbeResult struct {
	Target            string   `json:"target"`
	Banner            string   `json:"banner,omitempty"`
	KEXAlgorithms     []string `json:"kex_algorithms,omitempty"`
	HostKeyAlgorithms []string `json:"host_key_algorithms,omitempty"`
	PQCKEXActive      bool     `json:"pqc_kex_active"`
	PQCHostKeyActive  bool     `json:"pqc_host_key_active"`
	Error             string   `json:"error,omitempty"`
}

// SSH connects directly over TCP, exchanges RFC 4253 version banners, and parses
// the server's SSH_MSG_KEXINIT packet without shelling out to external ssh binaries.
func SSH(ctx context.Context, target string, timeout time.Duration) SSHProbeResult {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "22")
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return SSHProbeResult{Target: target, Error: err.Error()}
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	reader := bufio.NewReaderSize(conn, 8192)
	banner, err := readSSHBanner(reader)
	if err != nil {
		return SSHProbeResult{Target: target, Error: err.Error()}
	}
	if _, writeErr := io.WriteString(conn, "SSH-2.0-LatisProbe\r\n"); writeErr != nil {
		return SSHProbeResult{Target: target, Banner: banner, Error: fmt.Sprintf("write client banner: %v", writeErr)}
	}

	kexAlgos, hostKeyAlgos, err := readSSHKexInit(reader)
	if err != nil {
		return SSHProbeResult{Target: target, Banner: banner, Error: err.Error()}
	}

	res := SSHProbeResult{
		Target:            target,
		Banner:            banner,
		KEXAlgorithms:     kexAlgos,
		HostKeyAlgorithms: hostKeyAlgos,
	}
	for _, k := range kexAlgos {
		if strings.Contains(strings.ToLower(k), "mlkem") {
			res.PQCKEXActive = true
			break
		}
	}
	for _, hk := range hostKeyAlgos {
		if policy.IsValidSSHMLDSA(hk) {
			res.PQCHostKeyActive = true
			break
		}
	}
	return res
}

func readSSHBanner(r *bufio.Reader) (string, error) {
	for range 32 {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("read SSH banner: %w", err)
		}
		if len(line) > 512 {
			return "", errors.New("SSH banner line exceeded 512 bytes")
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			return trimmed, nil
		}
	}
	return "", errors.New("SSH server sent too many pre-banner lines")
}

func readSSHKexInit(r *bufio.Reader) ([]string, []string, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, nil, fmt.Errorf("read SSH packet length: %w", err)
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen < 2 || pktLen > 65536 {
		return nil, nil, fmt.Errorf("invalid SSH packet length %d", pktLen)
	}
	pkt := make([]byte, pktLen)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, nil, fmt.Errorf("read SSH packet payload: %w", err)
	}
	padLen := int(pkt[0])
	if 1+padLen >= len(pkt) {
		return nil, nil, fmt.Errorf("invalid SSH padding length %d for packet %d", padLen, pktLen)
	}
	payload := pkt[1 : len(pkt)-padLen]
	if len(payload) < 17 {
		return nil, nil, fmt.Errorf("truncated SSH KEXINIT payload (%d bytes)", len(payload))
	}
	if payload[0] != 20 {
		return nil, nil, fmt.Errorf("expected SSH_MSG_KEXINIT (20), got message type %d", payload[0])
	}

	kex, next, err := readSSHNameList(payload, 17)
	if err != nil {
		return nil, nil, fmt.Errorf("parse kex_algorithms: %w", err)
	}
	hostKeys, _, err := readSSHNameList(payload, next)
	if err != nil {
		return nil, nil, fmt.Errorf("parse server_host_key_algorithms: %w", err)
	}
	return kex, hostKeys, nil
}

func readSSHNameList(payload []byte, offset int) ([]string, int, error) {
	if offset+4 > len(payload) {
		return nil, offset, errors.New("truncated name-list length")
	}
	n := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
	offset += 4
	if n < 0 || offset+n > len(payload) {
		return nil, offset, fmt.Errorf("name-list length %d exceeds payload", n)
	}
	if n == 0 {
		return []string{}, offset, nil
	}
	raw := string(payload[offset : offset+n])
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out, offset + n, nil
}
