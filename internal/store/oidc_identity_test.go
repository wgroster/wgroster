package store

import (
	"errors"
	"testing"
	"time"
)

func TestBindOIDCIdentity(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	if err := s.BindOIDCIdentity("alice", "https://idp", "sub-a", now); err != nil {
		t.Fatalf("first bind: %v", err)
	}
	if err := s.BindOIDCIdentity("alice", "https://idp", "sub-a", now); err != nil {
		t.Errorf("same identity again: %v", err)
	}
	if err := s.BindOIDCIdentity("alice", "https://idp", "sub-m", now); !errors.Is(err, ErrOIDCLoginBound) {
		t.Errorf("other subject for alice: %v, want ErrOIDCLoginBound", err)
	}
	if err := s.BindOIDCIdentity("alice", "https://other-idp", "sub-a", now); !errors.Is(err, ErrOIDCLoginBound) {
		t.Errorf("same subject from another issuer: %v, want ErrOIDCLoginBound", err)
	}
	if err := s.BindOIDCIdentity("alice2", "https://idp", "sub-a", now); !errors.Is(err, ErrOIDCSubjectBound) {
		t.Errorf("alice's subject under another login: %v, want ErrOIDCSubjectBound", err)
	}

	if found, err := s.UnbindOIDCIdentity("nobody"); err != nil || found {
		t.Errorf("unbind unknown login: found=%v err=%v", found, err)
	}
	if found, err := s.UnbindOIDCIdentity("alice"); err != nil || !found {
		t.Fatalf("unbind alice: found=%v err=%v", found, err)
	}
	if err := s.BindOIDCIdentity("alice", "https://idp", "sub-new", now); err != nil {
		t.Errorf("rebind after unbind: %v", err)
	}
}
