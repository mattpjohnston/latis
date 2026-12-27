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
	"sync/atomic"
	"time"

	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/verify"
)

// SSHProbeResult captures RFC 4253 SSH_MSG_KEXINIT wire negotiation offers.
type SSHProbeResult struct {
	Target            string   `json:"target"`
	TCPConnected      bool     `json:"tcp_connected,omitempty"`
	DialedRemoteAddr  string   `json:"dialed_remote_addr,omitempty"`
	ProbeIncomplete   bool     `json:"probe_incomplete,omitempty"`
	Banner            string   `json:"banner,omitempty"`
	KEXAlgorithms     []string `json:"kex_algorithms,omitempty"`
	HostKeyAlgorithms []string `json:"host_key_algorithms,omitempty"`
	PQCKEXActive      bool     `json:"pqc_kex_active"`
	PQCHostKeyActive  bool     `json:"pqc_host_key_active"`
	Error             string   `json:"error,omitempty"`
}

// SSH connects directly over TCP, exchanges RFC 4253 version banners, and parses
// the server's SSH_MSG_KEXINIT packet without shelling out to external ssh binaries.
// Unconditional cloud IMDS (including 100.100.100.200 and NAT64-embedded IMDS),
// link-local, multicast, unspecified, 64:ff9b:1::/48, and reserved SSRF targets are
// refused before dialing. CGNAT and well-known NAT64 (64:ff9b::/96) are blocked when
// ssrfPolicy.BlockPrivate is set.
func SSH(ctx context.Context, target string, timeout time.Duration) SSHProbeResult {
	return SSHWithOptions(ctx, target, timeout, verify.SSRFPolicy{})
}

// SSHWithOptions connects directly over TCP using ssrfPolicy dial guards, exchanges
// RFC 4253 version banners, and parses the server's SSH_MSG_KEXINIT packet.
func SSHWithOptions(ctx context.Context, target string, timeout time.Duration, ssrfPolicy verify.SSRFPolicy) SSHProbeResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "22")
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return SSHProbeResult{
			Target:          target,
			ProbeIncomplete: true,
			Error:           ctxErr.Error(),
		}
	}

	dialDeadlineFromParentCtx := deadlineFromParentCtx(ctx, timeout)

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := verify.DialGuarded(ctx, dialer, "tcp", target, ssrfPolicy)
	if err != nil {
		incomplete := isParentContextError(ctx, err) ||
			(isNetTimeoutError(err) && (dialDeadlineFromParentCtx || ctx.Err() != nil))
		return SSHProbeResult{
			Target:          target,
			ProbeIncomplete: incomplete,
			Error:           err.Error(),
		}
	}
	defer func() { _ = conn.Close() }()

	remoteAddr := ""
	if ra := conn.RemoteAddr(); ra != nil {
		remoteAddr = ra.String()
	}
	res := SSHProbeResult{
		Target:           target,
		TCPConnected:     true,
		DialedRemoteAddr: remoteAddr,
	}

	deadline := time.Now().Add(timeout)
	deadlineFromParentCtx := false
	if ctxDeadline, ok := ctx.Deadline(); ok && !ctxDeadline.After(deadline) {
		deadline = ctxDeadline
		deadlineFromParentCtx = true
	}
	_ = conn.SetDeadline(deadline)

	var closedByParentCtx atomic.Bool
	stopCancel := context.AfterFunc(ctx, func() {
		closedByParentCtx.Store(true)
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	defer stopCancel()

	isInterrupted := func(opErr error) bool {
		return closedByParentCtx.Load() ||
			isParentContextError(ctx, opErr) ||
			(isNetTimeoutError(opErr) && (deadlineFromParentCtx || ctx.Err() != nil))
	}

	reader := bufio.NewReaderSize(conn, 8192)
	banner, err := readSSHBanner(reader)
	if err != nil {
		res.ProbeIncomplete = isInterrupted(err)
		res.Error = err.Error()
		return res
	}
	if _, writeErr := io.WriteString(conn, "SSH-2.0-LatisProbe\r\n"); writeErr != nil {
		res.Banner = banner
		res.ProbeIncomplete = isInterrupted(writeErr)
		res.Error = fmt.Sprintf("write client banner: %v", writeErr)
		return res
	}

	kexAlgos, hostKeyAlgos, err := readSSHKexInit(reader)
	if err != nil {
		res.Banner = banner
		res.ProbeIncomplete = isInterrupted(err)
		res.Error = err.Error()
		return res
	}

	res.Banner = banner
	res.KEXAlgorithms = kexAlgos
	res.HostKeyAlgorithms = hostKeyAlgos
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

func isNetTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

const (
	maxSSHBannerLines     = 32
	maxSSHBannerLineBytes = 512
)

func readSSHBanner(r *bufio.Reader) (string, error) {
	var buf [maxSSHBannerLineBytes]byte
	for range maxSSHBannerLines {
		// Read byte-by-byte from the shared bufio.Reader with a hard per-line bound
		// so a stream without '\n' cannot allocate unbounded memory while preserving
		// any coalesced SSH_MSG_KEXINIT bytes buffered after the banner's '\n'.
		n := 0
		for {
			b, err := r.ReadByte()
			if err != nil {
				return "", fmt.Errorf("read SSH banner: %w", err)
			}
			buf[n] = b
			n++
			if b == '\n' {
				break
			}
			if n >= maxSSHBannerLineBytes {
				return "", errors.New("SSH banner line exceeded 512 bytes")
			}
		}
		trimmed := strings.TrimRight(string(buf[:n]), "\r\n")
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
