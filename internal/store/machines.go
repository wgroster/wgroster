package store

import (
	"database/sql"
	"errors"
	"time"
)

const machineCols = `id, owner_uid, name, public_key, address, status, created_at, approved_at, approved_by, owner_name, icon, last_seen, dormant_since`

func scanMachine(sc interface{ Scan(...any) error }) (*Machine, error) {
	var m Machine
	var created, lastSeen, dormant int64
	var approved sql.NullInt64
	if err := sc.Scan(&m.ID, &m.OwnerUID, &m.Name, &m.PublicKey, &m.Address,
		&m.Status, &created, &approved, &m.ApprovedBy, &m.OwnerName, &m.Icon,
		&lastSeen, &dormant); err != nil {
		return nil, err
	}
	m.CreatedAt = time.Unix(created, 0)
	if lastSeen > 0 {
		m.LastSeen = time.Unix(lastSeen, 0)
	}
	if dormant > 0 {
		m.DormantSince = time.Unix(dormant, 0)
	}
	if approved.Valid {
		t := time.Unix(approved.Int64, 0)
		m.ApprovedAt = &t
	}
	return &m, nil
}

func (s *Store) CreateMachine(m *Machine) error {
	m.CreatedAt = time.Now()
	m.Status = StatusPending
	m.Icon = NormalizeIcon(m.Icon)
	res, err := s.db.Exec(`
		INSERT INTO machine (owner_uid, owner_name, name, public_key, address, status, created_at, pending_since, icon)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.OwnerUID, m.OwnerName, m.Name, m.PublicKey, "", StatusPending,
		m.CreatedAt.Unix(), m.CreatedAt.Unix(), m.Icon)
	if err != nil {
		return err
	}
	m.ID, err = res.LastInsertId()
	return err
}

func (s *Store) GetMachine(id int64) (*Machine, error) {
	row := s.db.QueryRow(`SELECT `+machineCols+` FROM machine WHERE id=?`, id)
	m, err := scanMachine(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

// UpdateMachineIdentity updates a machine's name, public key and device icon.
// A new public key gives every link a fresh preshared key (see
// rekeyOnNewPublicKey).
func (s *Store) UpdateMachineIdentity(id int64, name, publicKey, icon string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var oldKey string
	if err := tx.QueryRow(`SELECT public_key FROM machine WHERE id=?`, id).Scan(&oldKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if _, err := tx.Exec(`UPDATE machine SET name=?, public_key=?, icon=? WHERE id=?`,
		name, publicKey, NormalizeIcon(icon), id); err != nil {
		return err
	}
	if err := s.rekeyOnNewPublicKey(tx, id, oldKey, publicKey); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateOwnMachine applies an owner's edit of a machine's name, public key and
// device icon. A new public key on a machine that is not already pending sends
// it back to pending, in the same transaction: an active machine would
// otherwise hand concentrators a key no administrator approved, and a disabled
// one would come back into service with it on the next "enable". It reports
// whether the machine was sent back for review. A new public key also gives
// every link a fresh preshared key (see rekeyOnNewPublicKey).
func (s *Store) UpdateOwnMachine(id int64, name, publicKey, icon string) (requeued bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var oldKey, status string
	if err := tx.QueryRow(`SELECT public_key, status FROM machine WHERE id=?`, id).Scan(&oldKey, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, err
	}
	if _, err := tx.Exec(`UPDATE machine SET name=?, public_key=?, icon=? WHERE id=?`,
		name, publicKey, NormalizeIcon(icon), id); err != nil {
		return false, err
	}
	if err := s.rekeyOnNewPublicKey(tx, id, oldKey, publicKey); err != nil {
		return false, err
	}
	requeued = publicKey != oldKey && status != StatusPending
	if requeued {
		if _, err := tx.Exec(
			`UPDATE machine SET status=?, approved_at=NULL, approved_by='', pending_since=? WHERE id=?`,
			StatusPending, time.Now().Unix(), id); err != nil {
			return false, err
		}
	}
	return requeued, tx.Commit()
}

// SetMachineAddress assigns an address to a machine (without changing status).
func (s *Store) SetMachineAddress(id int64, address string) error {
	_, err := s.db.Exec(`UPDATE machine SET address=? WHERE id=?`, address, id)
	return err
}

// CountPending returns how many machines await an administrator's approval.
func (s *Store) CountPending() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM machine WHERE status=?`, StatusPending).Scan(&n)
	return n, err
}

// CountPendingByOwner returns how many pending machines a user has.
func (s *Store) CountPendingByOwner(uid string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM machine WHERE owner_uid=? AND status=?`,
		uid, StatusPending).Scan(&n)
	return n, err
}

// DeleteExpiredPending removes machines that have been awaiting review since
// before cutoff, and returns how many were deleted (freeing their address).
//
// The age is taken from pending_since, not created_at: a machine that was
// approved once and later sent back to pending (a key change, an offboarded
// owner) would otherwise be deleted on the very next sweep, since it was
// created long ago. Rows predating the column fall back to created_at.
func (s *Store) DeleteExpiredPending(cutoff time.Time) (int64, error) {
	res, err := s.db.Exec(`
		DELETE FROM machine
		WHERE status=?
		  AND (CASE WHEN pending_since > 0 THEN pending_since ELSE created_at END) < ?`,
		StatusPending, cutoff.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetMachinePending sends a machine back to pending (awaiting admin re-approval)
// while keeping its address and endpoint links so re-approval is one click. The
// review window restarts here, so pending retention gives the administrator the
// full delay to act rather than counting from the machine's creation.
func (s *Store) SetMachinePending(id int64) error {
	_, err := s.db.Exec(
		`UPDATE machine SET status=?, approved_at=NULL, approved_by='', pending_since=? WHERE id=?`,
		StatusPending, time.Now().Unix(), id)
	return err
}

// SetMachineDisabled takes a machine out of service: it drops out of every
// concentrator's expected peer list while keeping its address, endpoint links
// and approval record, so re-enabling it is a single write. Unlike sending it
// back to pending, this does not put it in the review queue, does not count
// against the owner's pending cap and is never swept by pending expiry.
func (s *Store) SetMachineDisabled(id int64) error {
	_, err := s.db.Exec(`UPDATE machine SET status=? WHERE id=?`, StatusDisabled, id)
	return err
}

// SetMachineActive puts a disabled machine back into service, recording the
// administrator who did it. The address and endpoint links it kept while
// disabled are reused as they are.
func (s *Store) SetMachineActive(id int64, approvedBy string) error {
	_, err := s.db.Exec(`UPDATE machine SET status=?, approved_at=?, approved_by=? WHERE id=?`,
		StatusActive, time.Now().Unix(), approvedBy, id)
	return err
}

// FlagMachineDormant records that the dormancy sweep has acted on a machine, so
// it is reported once rather than on every pass.
func (s *Store) FlagMachineDormant(id int64, at time.Time) error {
	_, err := s.db.Exec(`UPDATE machine SET dormant_since=? WHERE id=?`, at.Unix(), id)
	return err
}

// ClearMachineDormant drops the dormancy flag of a machine that has been seen
// again.
func (s *Store) ClearMachineDormant(id int64) error {
	_, err := s.db.Exec(`UPDATE machine SET dormant_since=0 WHERE id=?`, id)
	return err
}

// UpdateOwnerName refreshes the cached display name on all of a user's machines
// (called at login so it stays current and backfills older rows).
func (s *Store) UpdateOwnerName(uid, name string) error {
	_, err := s.db.Exec(`UPDATE machine SET owner_name=? WHERE owner_uid=?`, name, uid)
	return err
}

func (s *Store) MachineByPublicKey(pk string) (*Machine, error) {
	row := s.db.QueryRow(`SELECT `+machineCols+` FROM machine WHERE public_key=?`, pk)
	m, err := scanMachine(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

func (s *Store) ListMachinesByOwner(uid string) ([]*Machine, error) {
	return s.queryMachines(`SELECT `+machineCols+` FROM machine WHERE owner_uid=? ORDER BY created_at DESC`, uid)
}

func (s *Store) ListMachines() ([]*Machine, error) {
	// Pending first (they need a decision), then active, then disabled.
	return s.queryMachines(`SELECT ` + machineCols + ` FROM machine
		ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END, owner_uid, name`)
}

func (s *Store) queryMachines(q string, args ...any) ([]*Machine, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Machine
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DeleteMachine(id int64) error {
	_, err := s.db.Exec(`DELETE FROM machine WHERE id=?`, id)
	return err
}

// ApproveMachine assigns an address, links the endpoints and marks the machine
// active, all in one transaction. approvedBy records the acting administrator.
// A link created here gets a fresh preshared key (when a psk_key is
// configured): the device has to import a new config for a new [Peer] anyway.
func (s *Store) ApproveMachine(id int64, address string, endpointIDs []int64, approvedBy string) error {
	return s.assign(id, address, endpointIDs, true, approvedBy, true)
}

// ApproveExistingPeer is ApproveMachine for a peer a concentrator already
// carries, as configured before the portal knew it (adopting or linking a
// reported peer). Links created here get no preshared key: the device and the
// hub run without one today, and writing one on a single side would break a
// working tunnel. Links that already exist keep theirs.
func (s *Store) ApproveExistingPeer(id int64, address string, endpointIDs []int64, approvedBy string) error {
	return s.assign(id, address, endpointIDs, true, approvedBy, false)
}

// SetMachineAssignment updates a machine's address and endpoint links without
// touching its status, so editing a disabled machine does not silently put it
// back into service.
func (s *Store) SetMachineAssignment(id int64, address string, endpointIDs []int64) error {
	return s.assign(id, address, endpointIDs, false, "", true)
}

func (s *Store) assign(id int64, address string, endpointIDs []int64, activate bool, approvedBy string, newLinkPSK bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if activate {
		if _, err := tx.Exec(`UPDATE machine SET address=?, status=?, approved_at=?, approved_by=? WHERE id=?`,
			address, StatusActive, time.Now().Unix(), approvedBy, id); err != nil {
			return err
		}
	} else if _, err := tx.Exec(`UPDATE machine SET address=? WHERE id=?`, address, id); err != nil {
		return err
	}
	if err := s.replaceEndpoints(tx, id, endpointIDs, newLinkPSK); err != nil {
		return err
	}
	return tx.Commit()
}

// SetMachineEndpoints updates the endpoint links of a machine. New links get a
// preshared key (when a psk_key is configured).
func (s *Store) SetMachineEndpoints(id int64, endpointIDs []int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.replaceEndpoints(tx, id, endpointIDs, true); err != nil {
		return err
	}
	return tx.Commit()
}

// replaceEndpoints makes the machine's links exactly endpointIDs. It changes
// only the difference: a link that stays keeps its row, and with it its
// preshared key — rewriting every link on each admin save would silently drop
// the key from configs the devices already use. A link created here gets a new
// preshared key when newLinkPSK is set and a psk_key is configured.
func (s *Store) replaceEndpoints(tx *sql.Tx, machineID int64, endpointIDs []int64, newLinkPSK bool) error {
	current := map[int64]bool{}
	rows, err := tx.Query(`SELECT endpoint_id FROM machine_endpoint WHERE machine_id=?`, machineID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var eid int64
		if err := rows.Scan(&eid); err != nil {
			rows.Close()
			return err
		}
		current[eid] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	wanted := make(map[int64]bool, len(endpointIDs))
	for _, eid := range endpointIDs {
		wanted[eid] = true
	}
	for eid := range current {
		if !wanted[eid] {
			if _, err := tx.Exec(`DELETE FROM machine_endpoint WHERE machine_id=? AND endpoint_id=?`,
				machineID, eid); err != nil {
				return err
			}
		}
	}
	for _, eid := range endpointIDs {
		if current[eid] {
			continue
		}
		current[eid] = true // a repeated id is inserted once
		sealed := ""
		if newLinkPSK && s.psk != nil {
			if sealed, err = s.newSealedPSK(machineID, eid); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO machine_endpoint (machine_id, endpoint_id, psk) VALUES (?, ?, ?)`,
			machineID, eid, sealed); err != nil {
			return err
		}
	}
	return nil
}

// UsedAddresses returns every address currently assigned to a machine.
func (s *Store) UsedAddresses() ([]string, error) {
	rows, err := s.db.Query(`SELECT address FROM machine WHERE address <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// EndpointIDsForMachine returns the linked endpoint IDs.
func (s *Store) EndpointIDsForMachine(machineID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT endpoint_id FROM machine_endpoint WHERE machine_id=?`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// EndpointLinks returns machine-to-endpoint links keyed by machine id, for the
// whole fleet or, when ownerUID is non-empty, for that user's machines only.
// Listing pages use it to avoid one EndpointIDsForMachine query per machine.
func (s *Store) EndpointLinks(ownerUID string) (map[int64][]int64, error) {
	q := `SELECT machine_id, endpoint_id FROM machine_endpoint`
	var args []any
	if ownerUID != "" {
		q += ` WHERE machine_id IN (SELECT id FROM machine WHERE owner_uid=?)`
		args = append(args, ownerUID)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]int64{}
	for rows.Next() {
		var mid, eid int64
		if err := rows.Scan(&mid, &eid); err != nil {
			return nil, err
		}
		out[mid] = append(out[mid], eid)
	}
	return out, rows.Err()
}

// EndpointsForMachine returns the full endpoint records linked to a machine.
func (s *Store) EndpointsForMachine(machineID int64) ([]*Endpoint, error) {
	rows, err := s.db.Query(`SELECT `+endpointCols+` FROM endpoint e
		WHERE e.id IN (SELECT endpoint_id FROM machine_endpoint WHERE machine_id=?)
		ORDER BY e.name`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Endpoint
	for rows.Next() {
		e, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ActiveMachinesForEndpoint returns the active machines linked to an endpoint.
func (s *Store) ActiveMachinesForEndpoint(endpointID int64) ([]*Machine, error) {
	return s.queryMachines(`SELECT `+machineCols+` FROM machine
		WHERE status='active' AND id IN (SELECT machine_id FROM machine_endpoint WHERE endpoint_id=?)
		ORDER BY owner_uid, name`, endpointID)
}
