// Package awg opens an obfuscated WireGuard profile with the AmneziaWG Windows tunnel:
// Wintun, then device.IpcSet, then Up. The UAPI fields are those ToUAPI writes.
package awg

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"

	"vmvvpn/internal/sub"
)

// ErrFinalMask means the profile carries an xray finalmask.
// The AmneziaWG Windows tunnel has no field for those masks.
var ErrFinalMask = errors.New("finalmask is not an AmneziaWG setting")

// UAPI builds the configuration string passed to device.IpcSet.
func UAPI(s sub.Server, blockIPv6 bool) (string, error) {
	if s.WG == nil || s.WG.Ordinary() {
		return "", errors.New("ordinary WireGuard uses wireguard-nt")
	}
	if s.WG.FinalMask != nil {
		return "", ErrFinalMask
	}
	priv, err := keyHex(s.WG.PrivateKey)
	if err != nil {
		return "", err
	}
	pub, err := keyHex(s.WG.PublicKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	a := s.WG.Amnezia
	if a != nil {
		writeInt(&b, "jc", a.Jc)
		writeInt(&b, "jmin", a.Jmin)
		writeInt(&b, "jmax", a.Jmax)
		writeInt(&b, "s1", a.S1)
		writeInt(&b, "s2", a.S2)
		writeInt(&b, "s3", a.S3)
		writeInt(&b, "s4", a.S4)
		writeStr(&b, "h1", a.H1)
		writeStr(&b, "h2", a.H2)
		writeStr(&b, "h3", a.H3)
		writeStr(&b, "h4", a.H4)
		writeStr(&b, "i1", a.I1)
		writeStr(&b, "i2", a.I2)
		writeStr(&b, "i3", a.I3)
		writeStr(&b, "i4", a.I4)
		writeStr(&b, "i5", a.I5)
		if strings.TrimSpace(a.HeaderProtectionKey) != "" {
			hpk, err := keyHex(a.HeaderProtectionKey)
			if err != nil {
				return "", fmt.Errorf("HeaderProtectionKey: %w", err)
			}
			fmt.Fprintf(&b, "header_protection_key=%s\n", hpk)
		}
		writeStr(&b, "content_padding_addition", a.ContentPaddingAddition)
		writeStr(&b, "rekey_after_time", a.RekeyAfterTime)
		writeStr(&b, "rekey_timeout", a.RekeyTimeout)
		writeStr(&b, "reject_after_time", a.RejectAfterTime)
		writeStr(&b, "keepalive_timeout", a.KeepaliveTimeout)
		writeStr(&b, "max_handshake_attempts", a.MaxHandshakeAttempts)
		if a.RandomTrailers {
			b.WriteString("random_trailers=1\n")
		}
		if a.DisableCookies {
			b.WriteString("disable_cookies=1\n")
		}
	}
	b.WriteString("replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", pub)
	if s.WG.PresharedKey != "" {
		psk, err := keyHex(s.WG.PresharedKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", net.JoinHostPort(s.Address, fmt.Sprintf("%d", s.Port)))
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", s.WG.Keepalive)
	b.WriteString("replace_allowed_ips=true\n")
	n := 0
	for _, cidr := range s.WG.AllowedIPs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		if blockIPv6 && strings.Contains(cidr, ":") {
			continue
		}
		fmt.Fprintf(&b, "allowed_ip=%s\n", cidr)
		n++
	}
	if n == 0 {
		return "", errors.New("no allowed IPs")
	}
	return b.String(), nil
}

func writeInt(b *strings.Builder, key string, n int) {
	if n > 0 {
		fmt.Fprintf(b, "%s=%d\n", key, n)
	}
}

func writeStr(b *strings.Builder, key, val string) {
	if strings.TrimSpace(val) != "" {
		fmt.Fprintf(b, "%s=%s\n", key, strings.TrimSpace(val))
	}
}

func keyHex(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		raw, err := enc.DecodeString(s)
		if err == nil && len(raw) == 32 {
			return hex.EncodeToString(raw), nil
		}
	}
	return "", errors.New("WireGuard key is not 32 bytes")
}
