package store

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/wgroster/wgroster/internal/psk"
)

// ErrNoPSKKey is returned when a stored preshared key must be read but no
// psk_key is configured to decrypt it.
var ErrNoPSKKey = errors.New("a preshared key is stored but no psk_key is configured")

// SetPSKCipher enables preshared keys: new links get one, and stored ones can
// be read. Call it once, right after Open.
func (s *Store) SetPSKCipher(c *psk.Cipher) { s.psk = c }

// PSKEnabled reports whether preshared keys can be generated.
func (s *Store) PSKEnabled() bool { return s.psk != nil }

// linkContext binds a sealed key to its link (see psk.Cipher.Seal).
func linkContext(machineID, endpointID int64) string {
	return fmt.Sprintf("machine_endpoint:%d:%d", machineID, endpointID)
}

// newSealedPSK generates a preshared key for a link and returns it encrypted.
func (s *Store) newSealedPSK(machineID, endpointID int64) (string, error) {
	key, err := psk.Generate()
	if err != nil {
		return "", err
	}
	return s.psk.Seal(key, linkContext(machineID, endpointID))
}

// openPSK decrypts a stored key; an empty value means the link has none.
func (s *Store) openPSK(sealed string, machineID, endpointID int64) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if s.psk == nil {
		return "", ErrNoPSKKey
	}
	key, err := s.psk.Open(sealed, linkContext(machineID, endpointID))
	if err != nil {
		return "", fmt.Errorf("link machine %d / endpoint %d: %w", machineID, endpointID, err)
	}
	return key, nil
}

// MachinePSKs returns the preshared key of each of a machine's links, keyed by
// endpoint id, decrypted. A link without one is absent from the map.
func (s *Store) MachinePSKs(machineID int64) (map[int64]string, error) {
	return s.linkPSKs(`SELECT machine_id, endpoint_id, psk FROM machine_endpoint
		WHERE machine_id=? AND psk <> ''`, machineID, false)
}

// EndpointPSKs returns the preshared key of each machine linked to an
// endpoint, keyed by machine id, decrypted. A link without one is absent.
func (s *Store) EndpointPSKs(endpointID int64) (map[int64]string, error) {
	return s.linkPSKs(`SELECT machine_id, endpoint_id, psk FROM machine_endpoint
		WHERE endpoint_id=? AND psk <> ''`, endpointID, true)
}

func (s *Store) linkPSKs(q string, id int64, byMachine bool) (map[int64]string, error) {
	rows, err := s.db.Query(q, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var mid, eid int64
		var sealed string
		if err := rows.Scan(&mid, &eid, &sealed); err != nil {
			return nil, err
		}
		key, err := s.openPSK(sealed, mid, eid)
		if err != nil {
			return nil, err
		}
		if byMachine {
			out[mid] = key
		} else {
			out[eid] = key
		}
	}
	return out, rows.Err()
}

// PSKLinks reports which links hold a preshared key, keyed by machine id then
// endpoint id, for the whole fleet or, when ownerUID is non-empty, for that
// user's machines only. Nothing is decrypted: listing pages only show whether
// a key is there.
func (s *Store) PSKLinks(ownerUID string) (map[int64]map[int64]bool, error) {
	q := `SELECT machine_id, endpoint_id FROM machine_endpoint WHERE psk <> ''`
	var args []any
	if ownerUID != "" {
		q += ` AND machine_id IN (SELECT id FROM machine WHERE owner_uid=?)`
		args = append(args, ownerUID)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[int64]bool{}
	for rows.Next() {
		var mid, eid int64
		if err := rows.Scan(&mid, &eid); err != nil {
			return nil, err
		}
		if out[mid] == nil {
			out[mid] = map[int64]bool{}
		}
		out[mid][eid] = true
	}
	return out, rows.Err()
}

// GenerateMachinePSKs gives a machine's links new preshared keys: only the
// links that have none, or, with rotate, all of them. It returns how many keys
// were written. Every link of the machine changes in one transaction, so the
// config shown next is consistent with what the concentrators will pull.
func (s *Store) GenerateMachinePSKs(machineID int64, rotate bool) (int, error) {
	if s.psk == nil {
		return 0, ErrNoPSKKey
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := s.generatePSKsTx(tx, machineID, rotate)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// generatePSKsTx is GenerateMachinePSKs inside the caller's transaction. It
// needs a cipher; callers check PSKEnabled.
func (s *Store) generatePSKsTx(tx *sql.Tx, machineID int64, rotate bool) (int, error) {
	q := `SELECT endpoint_id FROM machine_endpoint WHERE machine_id=?`
	if !rotate {
		q += ` AND psk = ''`
	}
	rows, err := tx.Query(q, machineID)
	if err != nil {
		return 0, err
	}
	var eids []int64
	for rows.Next() {
		var eid int64
		if err := rows.Scan(&eid); err != nil {
			rows.Close()
			return 0, err
		}
		eids = append(eids, eid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, eid := range eids {
		sealed, err := s.newSealedPSK(machineID, eid)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE machine_endpoint SET psk=? WHERE machine_id=? AND endpoint_id=?`,
			sealed, machineID, eid); err != nil {
			return 0, err
		}
	}
	return len(eids), nil
}

// rekeyOnNewPublicKey gives every link of a machine a fresh preshared key when
// its public key changes. The device must import a new config for its new key
// anyway, so the keys that travelled with the old one (in an old config file,
// a backup of the old device) are retired at no extra cost. Without a cipher
// it does nothing: links keep whatever they had.
func (s *Store) rekeyOnNewPublicKey(tx *sql.Tx, machineID int64, oldKey, newKey string) error {
	if oldKey == newKey || s.psk == nil {
		return nil
	}
	_, err := s.generatePSKsTx(tx, machineID, true)
	return err
}

// ReencryptPSKs re-encrypts with the current psk_key every stored key that
// only the previous one opens, in one transaction, and returns how many it
// rewrote. It is how psk_key is rotated: start once with the new key as
// psk_key and the old one as psk_key_previous. The preshared keys themselves
// do not change, so no device or concentrator is affected.
func (s *Store) ReencryptPSKs(previous *psk.Cipher) (int, error) {
	if s.psk == nil {
		return 0, ErrNoPSKKey
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	type row struct {
		mid, eid int64
		sealed   string
	}
	rows, err := tx.Query(`SELECT machine_id, endpoint_id, psk FROM machine_endpoint WHERE psk <> ''`)
	if err != nil {
		return 0, err
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.mid, &r.eid, &r.sealed); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	n := 0
	for _, r := range all {
		ctx := linkContext(r.mid, r.eid)
		if _, err := s.psk.Open(r.sealed, ctx); err == nil {
			continue // already under the current key
		}
		key, err := previous.Open(r.sealed, ctx)
		if err != nil {
			// Neither key opens it: leave it for VerifyPSKs to report.
			continue
		}
		sealed, err := s.psk.Seal(key, ctx)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE machine_endpoint SET psk=? WHERE machine_id=? AND endpoint_id=?`,
			sealed, r.mid, r.eid); err != nil {
			return 0, err
		}
		n++
	}
	return n, tx.Commit()
}

// VerifyPSKs decrypts every stored preshared key and returns how many there
// are. Run at startup, it turns a missing or wrong psk_key into a refusal to
// start instead of configs silently served without their keys (a broken
// tunnel for every migrated link).
func (s *Store) VerifyPSKs() (int, error) {
	rows, err := s.db.Query(`SELECT machine_id, endpoint_id, psk FROM machine_endpoint WHERE psk <> ''`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var mid, eid int64
		var sealed string
		if err := rows.Scan(&mid, &eid, &sealed); err != nil {
			return n, err
		}
		if _, err := s.openPSK(sealed, mid, eid); err != nil {
			return n, err
		}
		n++
	}
	return n, rows.Err()
}
