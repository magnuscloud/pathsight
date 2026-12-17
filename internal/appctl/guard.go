package appctl

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// localOnly refuses Quit and Update requests that did not come from
// PathSight's own page in a browser on this computer:
//   - the Host header must be localhost or a loopback IP (stops DNS rebinding),
//   - a browser must not mark the request as coming from another site
//     (Sec-Fetch-Site), and any Origin must be this server's own,
//   - a POST must carry X-PathSight: 1 and a JSON body, which a page on
//     another site cannot send without a CORS preflight PathSight never
//     approves.
//
// The API server checks the Host for every request too; this check stays
// here so the handler is safe wherever it is mounted.
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Quit and Update only work from this computer (open PathSight at http://127.0.0.1)"})
			return
		}
		switch strings.ToLower(r.Header.Get("Sec-Fetch-Site")) {
		case "", "same-origin", "none":
		default:
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request refused"})
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request refused"})
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("X-PathSight") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing X-PathSight header or JSON body"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func loopbackHost(hostport string) bool {
	h := hostport
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
