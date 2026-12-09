package verify

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
)

const (
	// TLSExtCompressCertificate is RFC 8879 certificate compression (0x001b).
	TLSExtCompressCertificate uint16 = 0x001b
	// TLSExtSupportedVersions is RFC 8446 supported_versions (0x002b).
	TLSExtSupportedVersions uint16 = 0x002b
	// TLSExtKeyShare is RFC 8446 key_share (0x0033).
	TLSExtKeyShare uint16 = 0x0033
	// TLSExtTrustAnchors is IETF PLANTS / draft-ietf-tls-trust-anchor-ids (0xca34) used by Merkle Tree Certificates.
	TLSExtTrustAnchors uint16 = 0xca34

	maxServerHelloCaptureBytes = 64 * 1024
	standardTCPMSSBytes        = 1460
)

// flightStats summarizes wire-level TLS handshake bytes and ServerHello extensions.
type flightStats struct {
	ClientFlightBytes   int
	ServerFlightBytes   int
	TotalHandshakeBytes int
	ServerFlightRecords int
	ServerExtensionIDs  []uint16
}

type flightCountingConn struct {
	net.Conn
	mu            sync.Mutex
	counting      bool
	clientBytes   int
	serverBytes   int
	serverCapture []byte
}

func newFlightCountingConn(c net.Conn) *flightCountingConn {
	return &flightCountingConn{
		Conn:     c,
		counting: true,
	}
}

func (f *flightCountingConn) Read(p []byte) (int, error) {
	n, err := f.Conn.Read(p)
	if n > 0 {
		f.mu.Lock()
		if f.counting {
			f.serverBytes += n
			if rem := maxServerHelloCaptureBytes - len(f.serverCapture); rem > 0 {
				take := n
				if take > rem {
					take = rem
				}
				f.serverCapture = append(f.serverCapture, p[:take]...)
			}
		}
		f.mu.Unlock()
	}
	return n, err
}

func (f *flightCountingConn) Write(p []byte) (int, error) {
	n, err := f.Conn.Write(p)
	if n > 0 {
		f.mu.Lock()
		if f.counting {
			f.clientBytes += n
		}
		f.mu.Unlock()
	}
	return n, err
}

func (f *flightCountingConn) StopAndSnapshot() flightStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counting = false

	records, extIDs := parseTLSServerFlight(f.serverCapture)
	return flightStats{
		ClientFlightBytes:   f.clientBytes,
		ServerFlightBytes:   f.serverBytes,
		TotalHandshakeBytes: f.clientBytes + f.serverBytes,
		ServerFlightRecords: records,
		ServerExtensionIDs:  extIDs,
	}
}

// ParseServerHelloExtensions extracts TLS extension IDs from the plaintext ServerHello
// inside one or more raw TLS records.
func ParseServerHelloExtensions(rawRecords []byte) []uint16 {
	_, extIDs := parseTLSServerFlight(rawRecords)
	return extIDs
}

// RFC 8446 §4.1.3 HelloRetryRequest sentinel random (SHA-256("HelloRetryRequest")).
var tls13HRRRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

func parseTLSServerFlight(raw []byte) (recordCount int, extIDs []uint16) {
	var handshakeBuf []byte
	parsedHello := false

	pos := 0
	for pos+5 <= len(raw) {
		recType := raw[pos]
		recLen := int(binary.BigEndian.Uint16(raw[pos+3 : pos+5]))
		if recLen < 0 || pos+5+recLen > len(raw) {
			break
		}
		recordCount++
		payload := raw[pos+5 : pos+5+recLen]
		pos += 5 + recLen

		if recType == 0x16 && !parsedHello { // Handshake record
			handshakeBuf = append(handshakeBuf, payload...)
			for len(handshakeBuf) >= 4 {
				msgLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
				if len(handshakeBuf) < 4+msgLen {
					break
				}
				msg := handshakeBuf[:4+msgLen]
				handshakeBuf = handshakeBuf[4+msgLen:]
				ids, isHRR, ok := extractServerHelloExtensionIDs(msg)
				if ok && !isHRR {
					extIDs = ids
					parsedHello = true
					break
				}
			}
		}
	}
	return recordCount, extIDs
}

func extractServerHelloExtensionIDs(hs []byte) (ids []uint16, isHRR bool, ok bool) {
	if len(hs) < 4 || hs[0] != 0x02 { // HandshakeType server_hello
		return nil, false, false
	}
	bodyLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+bodyLen {
		return nil, false, false
	}
	body := hs[4 : 4+bodyLen]

	// ServerHello layout:
	// 2 bytes legacy_version + 32 bytes random = 34 bytes
	// 1 byte session_id length + session_id
	// 2 bytes cipher_suite + 1 byte compression_method
	// optional 2 bytes extensions length + extensions...
	off := 2 + 32
	if off >= len(body) {
		return nil, false, false
	}
	if string(body[2:34]) == string(tls13HRRRandom[:]) {
		isHRR = true
	}
	sessLen := int(body[off])
	off += 1 + sessLen + 2 + 1
	if off > len(body) {
		return nil, isHRR, false
	}
	if off == len(body) {
		return nil, isHRR, true // ServerHello without extensions
	}
	if off+2 > len(body) {
		return nil, isHRR, false
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotal > len(body) {
		return nil, isHRR, false
	}

	end := off + extTotal
	for off+4 <= end {
		extID := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > end {
			break
		}
		ids = append(ids, extID)
		off += extLen
	}
	return ids, isHRR, true
}

// FormatTLSExtensionID maps well-known PQC/MTC/TLS 1.3 extension IDs to canonical names.
func FormatTLSExtensionID(id uint16) string {
	switch id {
	case TLSExtCompressCertificate:
		return "compress_certificate"
	case TLSExtSupportedVersions:
		return "supported_versions"
	case TLSExtKeyShare:
		return "key_share"
	case TLSExtTrustAnchors:
		return "trust_anchors"
	case 0x0029:
		return "pre_shared_key"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

func estimateTCPMSSSegments(bytes int) int {
	if bytes <= 0 {
		return 0
	}
	return (bytes + standardTCPMSSBytes - 1) / standardTCPMSSBytes
}
