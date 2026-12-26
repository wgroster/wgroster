package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// maxPictureBytes caps a downloaded avatar; directory photos are smaller.
	maxPictureBytes = 1 << 20
	pictureTimeout  = 5 * time.Second
)

// pictureClient never follows a redirect: a redirect could lead outside the
// hosts the URL was checked against.
var pictureClient = &http.Client{
	Timeout: pictureTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// pictureAllowed reports whether the avatar URL of an ID token may be
// downloaded: from the issuer's host or a host of oidc.picture_hosts, over
// HTTPS (plain HTTP only when the issuer itself is, as in a test setup). The
// URL comes from the token, so without this the portal would fetch whatever a
// token names — an internal service included.
func (s *Server) pictureAllowed(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("not an absolute URL")
	}
	issuer, err := url.Parse(s.cfg.OIDC.Issuer)
	if err != nil {
		return nil, err
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && issuer.Scheme == "http":
	default:
		return nil, fmt.Errorf("scheme %q not allowed", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if hostPort(u) != hostPort(issuer) &&
		!slices.ContainsFunc(s.cfg.OIDC.PictureHosts, func(h string) bool { return strings.EqualFold(h, host) }) {
		return nil, fmt.Errorf("host %q is neither the issuer's nor in oidc.picture_hosts", u.Host)
	}
	return u, nil
}

// hostPort is the lower-cased host and port of u, the scheme's default port
// spelled out, so https://idp and https://idp:443 compare equal.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// fetchPicture downloads the avatar named by the picture claim, returning the
// image only: anything else (an error page, an SVG, more than 1 MiB) is
// refused.
func (s *Server) fetchPicture(ctx context.Context, raw string) ([]byte, error) {
	u, err := s.pictureAllowed(raw)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, pictureTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "image/*")
	resp, err := pictureClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPictureBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPictureBytes {
		return nil, errors.New("larger than 1 MiB")
	}
	// Sniffed, not trusted from the response: DetectContentType reports no
	// SVG, so a script-bearing image cannot get through.
	if !strings.HasPrefix(http.DetectContentType(body), "image/") {
		return nil, errors.New("not an image")
	}
	return body, nil
}
