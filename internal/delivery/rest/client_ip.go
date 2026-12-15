package rest

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// clientIPFromRequest визначає IP клієнта за X-Forwarded-For: RemoteAddr тут завжди належить api-gateway.
// Список читається справа наліво, бо ліву частину клієнт може підробити, а внутрішні адреси — це наші проксі.
// Якщо публічної адреси немає (локальна розробка), береться найперша.
func clientIPFromRequest(r *http.Request) string {
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")

	firstIP := ""
	for i := len(forwarded) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(forwarded[i]))
		if err != nil {
			continue
		}

		addr = addr.Unmap().WithZone("")
		firstIP = addr.String()
		if !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
			return firstIP
		}
	}

	if firstIP != "" {
		return firstIP
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
