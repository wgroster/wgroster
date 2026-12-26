package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
)

// Flash messages travel in the redirect URL (?ok=… or ?err=…) and every page
// shows them in its banner. Unsigned, any link to the portal could put words
// of its author's choosing in that banner ("your session expired, sign in at
// …"). redirectMsg therefore signs the message, and render shows only a
// message whose signature checks out.

type flashKeyCtx struct{}

// withFlashKey makes the flash signing key available to redirectMsg, which is
// called from handlers that have no Server at hand.
func (s *Server) withFlashKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), flashKeyCtx{}, s.flashKey())))
	})
}

// flashKey derives the signing key from the session key, domain-separated
// from the session and OIDC flow signatures.
func (s *Server) flashKey() []byte {
	mac := hmac.New(sha256.New, []byte(s.cfg.SessionKey))
	mac.Write([]byte("flash\x00"))
	return mac.Sum(nil)
}

// signFlash signs one message of one kind ("ok" or "err"), so a signature
// cannot move an error into the success banner or the other way round.
func signFlash(key []byte, kind, msg string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(kind + "\x00" + msg))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// redirectMsg redirects to path with a signed flash message of kind "ok" or
// "err". Without a key in the context (a handler reached outside Handler) the
// message goes unsigned, and is therefore not shown.
func redirectMsg(w http.ResponseWriter, r *http.Request, path, kind, msg string) {
	q := url.Values{kind: {msg}}
	if key, ok := r.Context().Value(flashKeyCtx{}).([]byte); ok {
		q.Set("sig", signFlash(key, kind, msg))
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	http.Redirect(w, r, path+sep+q.Encode(), http.StatusSeeOther)
}

// flashFrom returns the success and error messages of the request URL, each
// only when signed by this portal.
func (s *Server) flashFrom(r *http.Request) (ok, errMsg string) {
	q := r.URL.Query()
	sig, key := q.Get("sig"), s.flashKey()
	valid := func(kind string) string {
		msg := q.Get(kind)
		if msg == "" || !hmac.Equal([]byte(sig), []byte(signFlash(key, kind, msg))) {
			return ""
		}
		return msg
	}
	return valid("ok"), valid("err")
}
