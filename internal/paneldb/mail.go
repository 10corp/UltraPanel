package paneldb

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/webstack"
)

// ErrNoMailNode: no node with the mail role is ready to host a new mail domain.
var ErrNoMailNode = errors.New("paneldb: no mail node is ready")

// ErrMailSuspended: the account is suspended, so its mailboxes can't sign in (ADR-020).
var ErrMailSuspended = errors.New("paneldb: the account is suspended")

// MailDomain is one mail domain as lists and its page show it.
type MailDomain struct {
	ID, Name, DomainID, AccountID, Username string
	// Node is the mail node's host name: the MX, and the IMAP and SMTP server.
	Node, NodeID, Selector, DKIMKey string
	// ZoneID is the domain's DNS zone when the panel hosts it ("" if not).
	ZoneID, Problem    string
	Mailboxes, Aliases int
	Desired, Observed  int64
	CreatedAt          time.Time
}

// Records are the DNS records the domain needs for mail.
func (m MailDomain) Records() []dnszone.Record {
	return mailcfg.Records(m.Node, m.Selector, m.DKIMKey)
}

type Mailbox struct {
	ID, Address, Problem string
	QuotaMB              int
	Desired, Observed    int64
}

type MailAlias struct {
	ID, Source, Problem string
	Destinations        []string
	Desired, Observed   int64
}

// The payloads mirror agent.proto MailDomainSpec, MailboxSpec and MailAliasSpec.
type MailDomainPayload struct {
	Domain       string `json:"domain"`
	DKIMSelector string `json:"dkim_selector"`
	// MaxHourlyEmail caps what each mailbox may send per hour (the plan's value; 0: no cap).
	MaxHourlyEmail int  `json:"max_hourly_email"`
	Suspended      bool `json:"suspended,omitempty"`
	// The account's website relay login (see syncRelay).
	RelayUser         string  `json:"relay_user,omitempty"`
	RelayPasswordHash string  `json:"relay_password_hash,omitempty"`
	SpamRejectScore   float64 `json:"spam_reject_score,omitempty"`
	SpamSubjectScore  float64 `json:"spam_subject_score,omitempty"`
	WebmailClient     string  `json:"webmail_client,omitempty"`
	Deleted           bool    `json:"deleted,omitempty"`
}

type MailboxPayload struct {
	Address      string `json:"address"`
	PasswordHash string `json:"password_hash"`
	QuotaBytes   int64  `json:"quota_bytes"`
	Suspended    bool   `json:"suspended,omitempty"`
	SieveScript  string `json:"sieve_script,omitempty"`
	Deleted      bool   `json:"deleted,omitempty"`
}

type MailAliasPayload struct {
	Source       string   `json:"source"`
	Destinations []string `json:"destinations"`
	Deleted      bool     `json:"deleted,omitempty"`
}

const problem = `coalesce((SELECT c->>'message' FROM jsonb_array_elements(%s.conditions) c WHERE c->>'status' = 'false' LIMIT 1), '')`

var mailDomainSelect = `
	SELECT m.id::text, d.name, d.id::text, a.id::text, p.username, n.hostname, m.mail_node_id::text, m.dkim_selector,
	       coalesce(m.dkim_public_key, ''),
	       coalesce((SELECT z.id::text FROM dns_zones z WHERE z.domain_id = d.id AND z.deleted_at IS NULL), ''),
	       ` + fmt.Sprintf(problem, "m") + `,
	       (SELECT count(*) FROM mailboxes x WHERE x.mail_domain_id = m.id AND x.deleted_at IS NULL),
	       (SELECT count(*) FROM mail_aliases x WHERE x.mail_domain_id = m.id AND x.deleted_at IS NULL),
	       m.desired_generation, m.observed_generation, m.created_at
	  FROM mail_domains m JOIN domains d ON d.id = m.domain_id JOIN accounts a ON a.id = m.account_id
	  JOIN principals p ON p.id = a.principal_id JOIN nodes n ON n.id = m.mail_node_id
	 WHERE m.deleted_at IS NULL`

func scanMailDomain(r pgx.CollectableRow) (MailDomain, error) {
	var m MailDomain
	err := r.Scan(&m.ID, &m.Name, &m.DomainID, &m.AccountID, &m.Username, &m.Node, &m.NodeID, &m.Selector, &m.DKIMKey,
		&m.ZoneID, &m.Problem, &m.Mailboxes, &m.Aliases, &m.Desired, &m.Observed, &m.CreatedAt)
	return m, err
}

func (db *DB) ListMailDomains(ctx context.Context, sc Scope) ([]MailDomain, error) {
	var out []MailDomain
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, mailDomainSelect+` AND `+sc.where("m.account_id", 1)+` ORDER BY d.name`, sc.args()...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanMailDomain)
		return err
	})
	return out, err
}

// MailDomainByID returns a mail domain (scoped) with its mailboxes and aliases.
func (db *DB) MailDomainByID(ctx context.Context, sc Scope, id string) (MailDomain, []Mailbox, []MailAlias, error) {
	if !reUUID.MatchString(id) {
		return MailDomain{}, nil, nil, ErrNotFound
	}
	var m MailDomain
	var boxes []Mailbox
	var aliases []MailAlias
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, mailDomainSelect+` AND m.id = $1 AND `+sc.where("m.account_id", 2), append([]any{id}, sc.args()...)...)
		if err != nil {
			return err
		}
		m, err = pgx.CollectExactlyOneRow(rows, scanMailDomain)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT id::text, local_part || '@' || $2, `+fmt.Sprintf(problem, "mailboxes")+`, quota_mb, desired_generation, observed_generation
			  FROM mailboxes WHERE mail_domain_id = $1 AND deleted_at IS NULL ORDER BY local_part`, id, m.Name)
		if err != nil {
			return err
		}
		boxes, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Mailbox, error) {
			var b Mailbox
			return b, r.Scan(&b.ID, &b.Address, &b.Problem, &b.QuotaMB, &b.Desired, &b.Observed)
		})
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT id::text, source_local_part || '@' || $2, `+fmt.Sprintf(problem, "mail_aliases")+`, destinations, desired_generation, observed_generation
			  FROM mail_aliases WHERE mail_domain_id = $1 AND deleted_at IS NULL ORDER BY source_local_part = '*', source_local_part`, id, m.Name)
		if err != nil {
			return err
		}
		aliases, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (MailAlias, error) {
			var a MailAlias
			return a, r.Scan(&a.ID, &a.Source, &a.Problem, &a.Destinations, &a.Desired, &a.Observed)
		})
		return err
	})
	return m, boxes, aliases, err
}

// CreateMailDomain turns on mail for a primary or addon domain. It goes to the mail node
// of the account's other mail domains, else the ready mail node with the fewest. If the
// panel hosts the domain's DNS, the zone gets MX, SPF and DMARC records (DKIM follows
// once the node reports its key).
func (db *DB) CreateMailDomain(ctx context.Context, sc Scope, domainID string, seal Sealer) (id, name string, err error) {
	if !reUUID.MatchString(domainID) {
		return "", "", ErrNotFound
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var accountID string
		err := tx.QueryRow(ctx, `
			SELECT account_id::text FROM domains
			 WHERE id = $1 AND kind IN ('primary','addon') AND deleted_at IS NULL AND `+sc.where("account_id", 2),
			append([]any{domainID}, sc.args()...)...).Scan(&accountID)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		if err := tx.QueryRow(ctx, `SELECT name FROM domains WHERE id = $1 AND deleted_at IS NULL FOR SHARE`, domainID).Scan(&name); err == pgx.ErrNoRows {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var nodeID, host string
		err = tx.QueryRow(ctx, `
			SELECT n.id::text, n.hostname FROM nodes n,
			       LATERAL (SELECT EXISTS (SELECT 1 FROM mail_domains m WHERE m.mail_node_id = n.id AND m.account_id = $1
			                                  AND m.deleted_at IS NULL) AS mine,
			                       (SELECT count(*) FROM mail_domains m WHERE m.mail_node_id = n.id AND m.deleted_at IS NULL) AS used) x
			 WHERE 'mail' = ANY(n.roles) AND (x.mine OR n.status = 'ready')
			 ORDER BY x.mine DESC, x.used, n.created_at LIMIT 1`, accountID).Scan(&nodeID, &host)
		if err == pgx.ErrNoRows {
			return ErrNoMailNode
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO mail_domains (account_id, domain_id, mail_node_id, dkim_selector) VALUES ($1, $2, $3, $4)
			RETURNING id::text`, accountID, domainID, nodeID, mailcfg.Selector).Scan(&id); err != nil {
			return mapConflict(err)
		}
		if err := zoneMailRecords(ctx, tx, domainID, mailcfg.Records(host, mailcfg.Selector, ""), true); err != nil {
			return err
		}
		if err := syncRelay(ctx, tx, accountID, seal); err != nil {
			return err
		}
		c, err := mailDomainChange(ctx, tx, id)
		if err != nil {
			return err
		}
		return Enqueue(ctx, tx, c, 1)
	})
	return id, name, err
}

// mailDomainChange builds a mail domain's change from its account's current state: its
// mailboxes can't sign in while the account is suspended, and the plan sets the send cap.
func mailDomainChange(ctx context.Context, tx pgx.Tx, id string) (Change, error) {
	c := Change{Kind: KindMailDomain, ID: id}
	var p MailDomainPayload
	var uid int
	err := tx.QueryRow(ctx, `
		SELECT d.name, m.dkim_selector, m.mail_node_id::text, pl.max_hourly_email,
		       (a.status = 'suspended' OR a.mail_relay_quarantined),
		       a.unix_uid, coalesce(a.mail_relay_hash, ''),
		       m.spam_reject_score, m.spam_subject_score, m.webmail_client
		  FROM mail_domains m JOIN domains d ON d.id = m.domain_id JOIN accounts a ON a.id = m.account_id
		  JOIN plans pl ON pl.id = a.plan_id
		 WHERE m.id = $1`, id).Scan(&p.Domain, &p.DKIMSelector, &c.NodeID, &p.MaxHourlyEmail, &p.Suspended, &uid, &p.RelayPasswordHash,
		&p.SpamRejectScore, &p.SpamSubjectScore, &p.WebmailClient)
	if p.RelayPasswordHash != "" {
		p.RelayUser = mailcfg.RelayUser(uid)
	}
	c.Payload = p
	return c, err
}

// syncRelay turns the account's website mail relay on with its first live mail domain (a
// new password: its hash for the mail node, the password sealed for the web node, once)
// and off after its last. Terminating accounts are left alone: their tenant goes anyway.
func syncRelay(ctx context.Context, tx pgx.Tx, accountID string, seal Sealer) error {
	var live, on bool
	var status string
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM mail_domains WHERE account_id = a.id AND deleted_at IS NULL),
		       a.mail_relay_hash IS NOT NULL, a.status
		  FROM accounts a WHERE a.id = $1`, accountID).Scan(&live, &on, &status); err != nil {
		return err
	}
	if live == on || status == "terminating" {
		return nil
	}
	return writeRelay(ctx, tx, accountID, seal, live)
}

// writeRelay turns the relay on with a new password (its hash for the mail node, the
// password sealed for the web node, once) or off, and queues the tenant.
func writeRelay(ctx context.Context, tx pgx.Tx, accountID string, seal Sealer, live bool) error {
	var password, hash string
	if live {
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		password = base64.RawURLEncoding.EncodeToString(b)
		var err error
		if hash, err = auth.HashMailPassword(password); err != nil {
			return err
		}
	}
	var gen int64
	if err := tx.QueryRow(ctx, `
		UPDATE accounts SET mail_relay_hash = NULLIF($2, ''), desired_generation = desired_generation + 1
		 WHERE id = $1 RETURNING desired_generation`, accountID, hash).Scan(&gen); err != nil {
		return err
	}
	p, nodeID, err := tenantPayload(ctx, tx, accountID)
	if err != nil {
		return err
	}
	c := Change{Kind: KindTenant, ID: accountID, NodeID: nodeID, Payload: p}
	if password != "" {
		if c.SecretEnc, err = seal([]byte(password), SecretAAD(KindTenant, accountID, gen)); err != nil {
			return err
		}
	}
	return Enqueue(ctx, tx, c, gen)
}

// pushMailDomains queues the account's mail domains again (suspension or plan changed).
func pushMailDomains(ctx context.Context, tx pgx.Tx, accountID string) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM mail_domains WHERE account_id = $1 AND deleted_at IS NULL ORDER BY id`, accountID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		c, err := mailDomainChange(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := Bump(ctx, tx, c); err != nil {
			return err
		}
	}
	return nil
}

// zoneMailRecords adds (keeping a record the zone already has in the same slot) or
// removes (exact matches only) mail records in the domain's zone, if the panel hosts it.
func zoneMailRecords(ctx context.Context, tx pgx.Tx, domainID string, want []dnszone.Record, add bool) error {
	var zoneID, origin string
	err := tx.QueryRow(ctx, `
		SELECT z.id::text, d.name FROM dns_zones z JOIN domains d ON d.id = z.domain_id
		 WHERE z.domain_id = $1 AND z.deleted_at IS NULL FOR UPDATE OF z`, domainID).Scan(&zoneID, &origin)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	rs, err := zoneRecords(ctx, tx, zoneID)
	if err != nil {
		return err
	}
	have, changed := plain(rs), false
	for _, w := range want {
		n, err := dnszone.Normalize(origin, w)
		if err != nil {
			return err
		}
		if !add {
			tag, err := tx.Exec(ctx, `DELETE FROM dns_records WHERE zone_id = $1 AND name = $2 AND type = $3 AND priority = $4 AND content = $5`,
				zoneID, n.Name, n.Type, n.Priority, n.Content)
			if err != nil {
				return err
			}
			changed = changed || tag.RowsAffected() > 0
			continue
		}
		if slices.ContainsFunc(have, mailcfg.Slot(n)) {
			continue
		}
		have, changed = append(have, n), true
		if err := insertRecord(ctx, tx, zoneID, n); err != nil {
			return err
		}
	}
	if !changed {
		return nil
	}
	if err := dnszone.Check(origin, have); err != nil {
		return err
	}
	c, err := zoneChange(ctx, tx, zoneID)
	if err != nil {
		return err
	}
	_, err = Bump(ctx, tx, c)
	return err
}

// SetDKIMKey stores the public key a mail node reported for a mail domain and puts it in
// the domain's zone, replacing an older one. key is base64 DER; a bad key is ignored.
func (db *DB) SetDKIMKey(ctx context.Context, id, key string) error {
	if !reUUID.MatchString(id) || mailcfg.DKIMKey(key) != nil {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var domainID, host, sel string
		var old *string
		err := tx.QueryRow(ctx, `
			SELECT m.domain_id::text, n.hostname, m.dkim_selector, m.dkim_public_key
			  FROM mail_domains m JOIN nodes n ON n.id = m.mail_node_id
			 WHERE m.id = $1 AND m.deleted_at IS NULL FOR UPDATE OF m`, id).Scan(&domainID, &host, &sel, &old)
		if err == pgx.ErrNoRows || (err == nil && old != nil && *old == key) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mail_domains SET dkim_public_key = $2 WHERE id = $1`, id, key); err != nil {
			return err
		}
		if old != nil {
			if err := zoneMailRecords(ctx, tx, domainID, mailcfg.Records(host, sel, *old)[3:], false); err != nil {
				return err
			}
		}
		return zoneMailRecords(ctx, tx, domainID, mailcfg.Records(host, sel, key)[3:], true)
	})
}

type lockedMailDomain struct {
	accountID, domainID, name, nodeID, host, sel, key string
	maxMailboxes, quotaMB                             int
}

// lockMailDomain checks scope and account state and locks the mail domain.
func lockMailDomain(ctx context.Context, tx pgx.Tx, sc Scope, id string) (lockedMailDomain, error) {
	var m lockedMailDomain
	if !reUUID.MatchString(id) {
		return m, ErrNotFound
	}
	err := tx.QueryRow(ctx, `SELECT account_id::text FROM mail_domains WHERE id = $1 AND deleted_at IS NULL AND `+sc.where("account_id", 2),
		append([]any{id}, sc.args()...)...).Scan(&m.accountID)
	if err == pgx.ErrNoRows {
		return m, ErrNotFound
	}
	if err != nil {
		return m, err
	}
	if status, _, err := lockAccount(ctx, tx, sc, m.accountID); err != nil {
		return m, err
	} else if status == "terminating" {
		return m, ErrNotFound
	}
	return loadMailDomain(ctx, tx, id)
}

// loadMailDomain locks a live mail domain and reads what changes to it need.
func loadMailDomain(ctx context.Context, tx pgx.Tx, id string) (lockedMailDomain, error) {
	var m lockedMailDomain
	var key *string
	err := tx.QueryRow(ctx, `
		SELECT m.account_id::text, d.id::text, d.name, n.id::text, n.hostname, m.dkim_selector, m.dkim_public_key,
		       pl.max_mailboxes, pl.mailbox_quota_mb
		  FROM mail_domains m JOIN domains d ON d.id = m.domain_id JOIN nodes n ON n.id = m.mail_node_id
		  JOIN accounts a ON a.id = m.account_id JOIN plans pl ON pl.id = a.plan_id
		 WHERE m.id = $1 AND m.deleted_at IS NULL FOR UPDATE OF m`, id).
		Scan(&m.accountID, &m.domainID, &m.name, &m.nodeID, &m.host, &m.sel, &key, &m.maxMailboxes, &m.quotaMB)
	if err == pgx.ErrNoRows {
		return m, ErrNotFound
	}
	if key != nil {
		m.key = *key
	}
	return m, err
}

// DeleteMailDomain turns mail off for a domain: its mailboxes and aliases go too, and
// the records it added leave the zone. Mail already stored stays on the node's disk.
func (db *DB) DeleteMailDomain(ctx context.Context, sc Scope, id string) (name string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, err := lockMailDomain(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		name = m.name
		return removeMailDomain(ctx, tx, id, m)
	})
	return name, err
}

func removeMailDomain(ctx context.Context, tx pgx.Tx, id string, m lockedMailDomain) error {
	for _, q := range []struct {
		kind Kind
		sql  string
	}{
		{KindMailbox, `SELECT id::text FROM mailboxes WHERE mail_domain_id = $1 AND deleted_at IS NULL ORDER BY id`},
		{KindMailAlias, `SELECT id::text FROM mail_aliases WHERE mail_domain_id = $1 AND deleted_at IS NULL ORDER BY id`},
	} {
		rows, err := tx.Query(ctx, q.sql, id)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, x := range ids {
			if err := removeMailItem(ctx, tx, q.kind, x, m); err != nil {
				return err
			}
		}
	}
	if _, err := MarkDeleted(ctx, tx, Change{Kind: KindMailDomain, ID: id, NodeID: m.nodeID,
		Payload: MailDomainPayload{Domain: m.name, DKIMSelector: m.sel, Deleted: true}}); err != nil {
		return err
	}
	if err := zoneMailRecords(ctx, tx, m.domainID, mailcfg.Records(m.host, m.sel, m.key), false); err != nil {
		return err
	}
	return syncRelay(ctx, tx, m.accountID, nil)
}

// removeMailDomains removes the mail domains of an account or of a domain (DeleteSite,
// TerminateAccount).
func removeMailDomains(ctx context.Context, tx pgx.Tx, accountID, domainID string) error {
	rows, err := tx.Query(ctx, `
		SELECT id::text FROM mail_domains
		 WHERE deleted_at IS NULL AND (account_id::text = $1 OR domain_id::text = $2) ORDER BY id FOR UPDATE`, accountID, domainID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		m, err := loadMailDomain(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := removeMailDomain(ctx, tx, id, m); err != nil {
			return err
		}
	}
	return nil
}

// CreateMailbox adds local@domain. quotaMB 0 takes the plan's mailbox size; it can't be
// over it. hash is from auth.HashMailPassword.
func (db *DB) CreateMailbox(ctx context.Context, sc Scope, mailDomainID, local, hash string, quotaMB int) (id, address string, err error) {
	if !mailcfg.ValidLocal(local) {
		return "", "", mailcfg.Error("Use lowercase letters, digits and . _ + - for the name.")
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, err := lockMailDomain(ctx, tx, sc, mailDomainID)
		if err != nil {
			return err
		}
		if quotaMB, err = mailboxQuota(quotaMB, m.quotaMB); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM mailboxes b JOIN mail_domains m ON m.id = b.mail_domain_id
			 WHERE m.account_id = $1 AND b.deleted_at IS NULL`, m.accountID).Scan(&count); err != nil {
			return err
		}
		if m.maxMailboxes > 0 && count >= m.maxMailboxes {
			return ErrPlanLimit
		}
		if err := noAlias(ctx, tx, mailDomainID, local); err != nil {
			return err
		}
		address = local + "@" + m.name
		if err := tx.QueryRow(ctx, `
			INSERT INTO mailboxes (mail_domain_id, local_part, password_hash, quota_mb) VALUES ($1, $2, $3, $4)
			RETURNING id::text`, mailDomainID, local, hash, quotaMB).Scan(&id); err != nil {
			return mapConflict(err)
		}
		return Enqueue(ctx, tx, Change{Kind: KindMailbox, ID: id, NodeID: m.nodeID,
			Payload: MailboxPayload{Address: address, PasswordHash: hash, QuotaBytes: int64(quotaMB) << 20}}, 1)
	})
	return id, address, err
}

func mailboxQuota(want, plan int) (int, error) {
	switch {
	case want < 0 || want > mailcfg.MaxQuotaMB:
		return 0, mailcfg.Error("Mailbox size must be a number of MB.")
	case want == 0:
		return plan, nil
	case plan > 0 && want > plan:
		return 0, mailcfg.Error(fmt.Sprintf("Mailbox size can be at most %d MB on this plan.", plan))
	}
	return want, nil
}

func noAlias(ctx context.Context, tx pgx.Tx, mailDomainID, local string) error {
	var taken bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mail_aliases WHERE mail_domain_id = $1 AND source_local_part = $2 AND deleted_at IS NULL)`,
		mailDomainID, local).Scan(&taken)
	if err == nil && taken {
		err = mailcfg.Error("An alias already uses that address. Remove it first.")
	}
	return err
}

// lockMailItem checks that a mailbox or alias belongs to the (scoped) mail domain and
// locks both. It returns the item's address.
func lockMailItem(ctx context.Context, tx pgx.Tx, sc Scope, kind Kind, mailDomainID, id string) (lockedMailDomain, string, error) {
	m, err := lockMailDomain(ctx, tx, sc, mailDomainID)
	if err != nil {
		return m, "", err
	}
	if !reUUID.MatchString(id) {
		return m, "", ErrNotFound
	}
	q := `SELECT local_part FROM mailboxes WHERE id = $1 AND mail_domain_id = $2 AND deleted_at IS NULL FOR UPDATE`
	if kind == KindMailAlias {
		q = `SELECT source_local_part FROM mail_aliases WHERE id = $1 AND mail_domain_id = $2 AND deleted_at IS NULL FOR UPDATE`
	}
	var local string
	if err := tx.QueryRow(ctx, q, id, mailDomainID).Scan(&local); err == pgx.ErrNoRows {
		return m, "", ErrNotFound
	} else if err != nil {
		return m, "", err
	}
	return m, local + "@" + m.name, nil
}

// WebmailTarget is the mailbox a webmail sign-in is for: its address and its mail node's
// id and host name.
func (db *DB) WebmailTarget(ctx context.Context, sc Scope, mailDomainID, id string) (address, nodeID, host string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, addr, err := lockMailItem(ctx, tx, sc, KindMailbox, mailDomainID, id)
		if err != nil {
			return err
		}
		var suspended bool
		if err := tx.QueryRow(ctx, `SELECT status = 'suspended' FROM accounts WHERE id = $1`, m.accountID).Scan(&suspended); err != nil {
			return err
		}
		if suspended {
			return ErrMailSuspended
		}
		address, nodeID, host = addr, m.nodeID, m.host
		return nil
	})
	return address, nodeID, host, err
}

// SetMailboxPassword replaces a mailbox's password hash while preserving active Sieve rules.
func (db *DB) SetMailboxPassword(ctx context.Context, sc Scope, mailDomainID, id, hash string) (address string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, addr, err := lockMailItem(ctx, tx, sc, KindMailbox, mailDomainID, id)
		if err != nil {
			return err
		}
		address = addr
		if _, err := tx.Exec(ctx, `UPDATE mailboxes SET password_hash = $2 WHERE id = $1`, id, hash); err != nil {
			return err
		}
		p, err := mailboxPayload(ctx, tx, id, addr)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, Change{Kind: KindMailbox, ID: id, NodeID: m.nodeID, Payload: p})
		return err
	})
	return address, err
}

// DeleteMailbox removes a mailbox from the node's maps; stored mail stays on disk.
func (db *DB) DeleteMailbox(ctx context.Context, sc Scope, mailDomainID, id string) (string, error) {
	return db.deleteMailItem(ctx, sc, KindMailbox, mailDomainID, id)
}

func (db *DB) DeleteMailAlias(ctx context.Context, sc Scope, mailDomainID, id string) (string, error) {
	return db.deleteMailItem(ctx, sc, KindMailAlias, mailDomainID, id)
}

func (db *DB) deleteMailItem(ctx context.Context, sc Scope, kind Kind, mailDomainID, id string) (address string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, addr, err := lockMailItem(ctx, tx, sc, kind, mailDomainID, id)
		if err != nil {
			return err
		}
		address = addr
		return removeMailItem(ctx, tx, kind, id, m)
	})
	return address, err
}

func removeMailItem(ctx context.Context, tx pgx.Tx, kind Kind, id string, m lockedMailDomain) error {
	var p any
	if kind == KindMailbox {
		b := MailboxPayload{Deleted: true}
		if err := tx.QueryRow(ctx, `SELECT local_part || '@' || $2, password_hash, quota_mb::bigint << 20 FROM mailboxes WHERE id = $1`, id, m.name).
			Scan(&b.Address, &b.PasswordHash, &b.QuotaBytes); err != nil {
			return err
		}
		p = b
	} else {
		a := MailAliasPayload{Deleted: true}
		if err := tx.QueryRow(ctx, `SELECT source_local_part || '@' || $2, destinations FROM mail_aliases WHERE id = $1`, id, m.name).
			Scan(&a.Source, &a.Destinations); err != nil {
			return err
		}
		p = a
	}
	_, err := MarkDeleted(ctx, tx, Change{Kind: kind, ID: id, NodeID: m.nodeID, Payload: p})
	return err
}

// CreateMailAlias forwards local@domain ("*" for every address without a mailbox) to
// destinations (from mailcfg.Destinations).
func (db *DB) CreateMailAlias(ctx context.Context, sc Scope, mailDomainID, local string, destinations []string) (id, source string, err error) {
	if local != "*" && !mailcfg.ValidLocal(local) {
		return "", "", mailcfg.Error("Use lowercase letters, digits and . _ + - for the name, or * for all other addresses.")
	}
	if len(destinations) == 0 || len(destinations) > mailcfg.MaxDestinations {
		return "", "", mailcfg.Error(fmt.Sprintf("Give 1 to %d destination addresses.", mailcfg.MaxDestinations))
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, err := lockMailDomain(ctx, tx, sc, mailDomainID)
		if err != nil {
			return err
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mailboxes WHERE mail_domain_id = $1 AND local_part = $2 AND deleted_at IS NULL)`,
			mailDomainID, local).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return mailcfg.Error("A mailbox already has that address.")
		}
		source = local + "@" + m.name
		p := MailAliasPayload{Source: source, Destinations: destinations}
		if err := mailcfg.CheckAlias(mailcfg.Alias{Source: p.Source, Destinations: p.Destinations}); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO mail_aliases (mail_domain_id, source_local_part, destinations) VALUES ($1, $2, $3)
			RETURNING id::text`, mailDomainID, local, destinations).Scan(&id); err != nil {
			return mapConflict(err)
		}
		return Enqueue(ctx, tx, Change{Kind: KindMailAlias, ID: id, NodeID: m.nodeID, Payload: p}, 1)
	})
	return id, source, err
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// mailboxPayload builds the full MailboxSpec payload (including active Sieve filter script).
func mailboxPayload(ctx context.Context, tx pgx.Tx, mailboxID, address string) (MailboxPayload, error) {
	var p MailboxPayload
	var quotaMB int64
	if err := tx.QueryRow(ctx, `SELECT password_hash, quota_mb, quarantined FROM mailboxes WHERE id = $1`, mailboxID).
		Scan(&p.PasswordHash, &quotaMB, &p.Suspended); err != nil {
		return p, err
	}
	p.Address = address
	p.QuotaBytes = quotaMB << 20

	rows, err := tx.Query(ctx, `
		SELECT id::text, name, priority, enabled, match_field, match_op, match_value, action, action_value
		  FROM mail_sieve_rules WHERE mailbox_id = $1 AND enabled ORDER BY priority, created_at, id`, mailboxID)
	if err != nil {
		return p, err
	}
	rules, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (mailcfg.SieveRule, error) {
		var sr mailcfg.SieveRule
		return sr, r.Scan(&sr.ID, &sr.Name, &sr.Priority, &sr.Enabled, &sr.MatchField, &sr.MatchOp, &sr.MatchValue, &sr.Action, &sr.ActionValue)
	})
	if err != nil {
		return p, err
	}
	p.SieveScript, err = mailcfg.RenderSieve(rules)
	return p, err
}

// SetCatchAllAlias sets or clears the catch-all (*@domain) forwarder on a mail domain cleanly.
func (db *DB) SetCatchAllAlias(ctx context.Context, sc Scope, mailDomainID, destination string) (source string, err error) {
	destination = strings.TrimSpace(strings.ToLower(destination))
	var dests []string
	if destination != "" {
		dests, err = mailcfg.Destinations(destination)
		if err != nil {
			return "", err
		}
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, err := lockMailDomain(ctx, tx, sc, mailDomainID)
		if err != nil {
			return err
		}
		source = "*@" + m.name
		var aliasID string
		err = tx.QueryRow(ctx, `
			SELECT id::text FROM mail_aliases
			 WHERE mail_domain_id = $1 AND source_local_part = '*' AND deleted_at IS NULL
			 FOR UPDATE`, mailDomainID).Scan(&aliasID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if destination == "" {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return removeMailItem(ctx, tx, KindMailAlias, aliasID, m)
		}
		p := MailAliasPayload{Source: source, Destinations: dests}
		if err := mailcfg.CheckAlias(mailcfg.Alias{Source: p.Source, Destinations: p.Destinations}); err != nil {
			return err
		}
		if errors.Is(err, pgx.ErrNoRows) {
			if err := tx.QueryRow(ctx, `
				INSERT INTO mail_aliases (mail_domain_id, source_local_part, destinations) VALUES ($1, '*', $2)
				RETURNING id::text`, mailDomainID, dests).Scan(&aliasID); err != nil {
				return mapConflict(err)
			}
			return Enqueue(ctx, tx, Change{Kind: KindMailAlias, ID: aliasID, NodeID: m.nodeID, Payload: p}, 1)
		}
		if _, err := tx.Exec(ctx, `UPDATE mail_aliases SET destinations = $2 WHERE id = $1`, aliasID, dests); err != nil {
			return err
		}
		_, err = Bump(ctx, tx, Change{Kind: KindMailAlias, ID: aliasID, NodeID: m.nodeID, Payload: p})
		return err
	})
	return source, err
}

// SieveRuleRow is a saved server-side Dovecot filter rule with metadata.
type SieveRuleRow struct {
	ID, MailboxID, Name, MatchField, MatchOp, MatchValue, Action, ActionValue string
	Priority                                                                  int
	Enabled                                                                   bool
	CreatedAt                                                                 time.Time
}

// MailboxInfo describes one mailbox and its node/account metadata for Sieve & IMAP migrations.
type MailboxInfo struct {
	ID, MailDomainID, Address, NodeID, AccountID, Status string
}

// MailboxByID returns a scoped mailbox and checks that it exists.
func (db *DB) MailboxByID(ctx context.Context, sc Scope, mailDomainID, mailboxID string) (MailboxInfo, error) {
	if !reUUID.MatchString(mailDomainID) || !reUUID.MatchString(mailboxID) {
		return MailboxInfo{}, ErrNotFound
	}
	var info MailboxInfo
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		var err error
		info, err = mailboxByIDTx(ctx, tx, sc, mailDomainID, mailboxID)
		return err
	})
	return info, err
}

func mailboxByIDTx(ctx context.Context, q queryRower, sc Scope, mailDomainID, mailboxID string) (MailboxInfo, error) {
	var info MailboxInfo
	err := q.QueryRow(ctx, `
		SELECT b.id::text, m.id::text, b.local_part || '@' || d.name, m.mail_node_id::text, m.account_id::text, a.status
		  FROM mailboxes b
		  JOIN mail_domains m ON m.id = b.mail_domain_id
		  JOIN domains d ON d.id = m.domain_id
		  JOIN accounts a ON a.id = m.account_id
		 WHERE b.id = $1 AND m.id = $2 AND b.deleted_at IS NULL AND m.deleted_at IS NULL AND `+sc.where("m.account_id", 3),
		append([]any{mailboxID, mailDomainID}, sc.args()...)...).
		Scan(&info.ID, &info.MailDomainID, &info.Address, &info.NodeID, &info.AccountID, &info.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return info, ErrNotFound
	}
	return info, err
}

// ListSieveRules returns the scoped mailbox header and its server-side filter rules ordered by priority.
func (db *DB) ListSieveRules(ctx context.Context, sc Scope, mailDomainID, mailboxID string) (MailboxInfo, []SieveRuleRow, error) {
	if !reUUID.MatchString(mailDomainID) || !reUUID.MatchString(mailboxID) {
		return MailboxInfo{}, nil, ErrNotFound
	}
	var info MailboxInfo
	var rules []SieveRuleRow
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		var err error
		info, err = mailboxByIDTx(ctx, tx, sc, mailDomainID, mailboxID)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT id::text, mailbox_id::text, name, priority, enabled, match_field, match_op, match_value, action, action_value, created_at
			  FROM mail_sieve_rules WHERE mailbox_id = $1 ORDER BY priority, created_at, id`, mailboxID)
		if err != nil {
			return err
		}
		rules, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SieveRuleRow, error) {
			var sr SieveRuleRow
			return sr, r.Scan(&sr.ID, &sr.MailboxID, &sr.Name, &sr.Priority, &sr.Enabled, &sr.MatchField, &sr.MatchOp, &sr.MatchValue, &sr.Action, &sr.ActionValue, &sr.CreatedAt)
		})
		return err
	})
	return info, rules, err
}

// CreateSieveRule validates a filter rule, inserts it, and reconciles the mailbox's .dovecot.sieve.
func (db *DB) CreateSieveRule(ctx context.Context, sc Scope, mailDomainID, mailboxID string, in SieveRuleRow) (id string, err error) {
	if in.Priority == 0 {
		in.Priority = 100
	}
	in.Name = strings.TrimSpace(in.Name)
	in.MatchValue = strings.TrimSpace(in.MatchValue)
	in.ActionValue = strings.TrimSpace(in.ActionValue)
	if err := mailcfg.ValidateSieveRule(mailcfg.SieveRule{
		Name: in.Name, Priority: in.Priority, Enabled: true,
		MatchField: in.MatchField, MatchOp: in.MatchOp, MatchValue: in.MatchValue,
		Action: in.Action, ActionValue: in.ActionValue,
	}); err != nil {
		return "", err
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, addr, err := lockMailItem(ctx, tx, sc, KindMailbox, mailDomainID, mailboxID)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO mail_sieve_rules (mailbox_id, name, priority, enabled, match_field, match_op, match_value, action, action_value)
			VALUES ($1, $2, $3, true, $4, $5, $6, $7, $8) RETURNING id::text`,
			mailboxID, in.Name, in.Priority, in.MatchField, in.MatchOp, in.MatchValue, in.Action, in.ActionValue).Scan(&id); err != nil {
			return mapConflict(err)
		}
		p, err := mailboxPayload(ctx, tx, mailboxID, addr)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, Change{Kind: KindMailbox, ID: mailboxID, NodeID: m.nodeID, Payload: p})
		return err
	})
	return id, err
}

// ToggleSieveRule enables or disables a Sieve rule and re-renders the mailbox filter script.
func (db *DB) ToggleSieveRule(ctx context.Context, sc Scope, mailDomainID, mailboxID, ruleID string) (enabled bool, err error) {
	if !reUUID.MatchString(ruleID) {
		return false, ErrNotFound
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, addr, err := lockMailItem(ctx, tx, sc, KindMailbox, mailDomainID, mailboxID)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			UPDATE mail_sieve_rules SET enabled = NOT enabled WHERE id = $1 AND mailbox_id = $2 RETURNING enabled`,
			ruleID, mailboxID).Scan(&enabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		p, err := mailboxPayload(ctx, tx, mailboxID, addr)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, Change{Kind: KindMailbox, ID: mailboxID, NodeID: m.nodeID, Payload: p})
		return err
	})
	return enabled, err
}

// DeleteSieveRule deletes a Sieve rule and re-renders the mailbox filter script.
func (db *DB) DeleteSieveRule(ctx context.Context, sc Scope, mailDomainID, mailboxID, ruleID string) (name string, err error) {
	if !reUUID.MatchString(ruleID) {
		return "", ErrNotFound
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, addr, err := lockMailItem(ctx, tx, sc, KindMailbox, mailDomainID, mailboxID)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `DELETE FROM mail_sieve_rules WHERE id = $1 AND mailbox_id = $2 RETURNING name`,
			ruleID, mailboxID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		p, err := mailboxPayload(ctx, tx, mailboxID, addr)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, Change{Kind: KindMailbox, ID: mailboxID, NodeID: m.nodeID, Payload: p})
		return err
	})
	return name, err
}

// MailMigration tracks an asynchronous IMAP copy into a hosted mailbox.
type MailMigration struct {
	ID, MailDomainID, MailboxID, Address, SourceHost, SourceUser, Status, Error string
	SourcePort                                                                  int
	SourceTLS                                                                   bool
	CopiedMessages                                                              int64
	CreatedAt                                                                   time.Time
	FinishedAt                                                                  *time.Time
}

// CreateMailMigration validates and inserts a queued IMAP migration job record.
func (db *DB) CreateMailMigration(ctx context.Context, sc Scope, mailDomainID, mailboxID, host string, port int, tls bool, user string) (id, nodeID, address string, err error) {
	host = strings.TrimSpace(strings.ToLower(host))
	user = strings.TrimSpace(user)
	if host == "" || !webstack.ValidDomain(host) || port < 1 || port > 65535 || user == "" || len(user) > 254 {
		return "", "", "", mailcfg.Error("Give a valid remote IMAP host name, port (1..65535), and username.")
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, addr, err := lockMailItem(ctx, tx, sc, KindMailbox, mailDomainID, mailboxID)
		if err != nil {
			return err
		}
		nodeID, address = m.nodeID, addr
		return tx.QueryRow(ctx, `
			INSERT INTO mail_migrations (mail_domain_id, mailbox_id, source_host, source_port, source_tls, source_user, status)
			VALUES ($1, $2, $3, $4, $5, $6, 'running') RETURNING id::text`,
			mailDomainID, mailboxID, host, port, tls, user).Scan(&id)
	})
	return id, nodeID, address, err
}

// UpdateMailMigration records progress or completion for an IMAP migration job.
func (db *DB) UpdateMailMigration(ctx context.Context, id, status string, copied int64, errMsg string) error {
	var fin any
	if status == "succeeded" || status == "failed" {
		now := time.Now()
		fin = &now
	}
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE mail_migrations SET status = $2, copied_messages = $3, error = $4, finished_at = coalesce($5, finished_at)
			 WHERE id = $1`, id, status, copied, errMsg, fin)
		return err
	})
}

// ListMailMigrations returns recent IMAP migration jobs for a mail domain.
func (db *DB) ListMailMigrations(ctx context.Context, sc Scope, mailDomainID string) ([]MailMigration, error) {
	if !reUUID.MatchString(mailDomainID) {
		return nil, ErrNotFound
	}
	var out []MailMigration
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT g.id::text, g.mail_domain_id::text, g.mailbox_id::text, b.local_part || '@' || d.name,
			       g.source_host, g.source_port, g.source_tls, g.source_user, g.status, g.copied_messages, g.error, g.created_at, g.finished_at
			  FROM mail_migrations g
			  JOIN mailboxes b ON b.id = g.mailbox_id
			  JOIN mail_domains m ON m.id = g.mail_domain_id
			  JOIN domains d ON d.id = m.domain_id
			 WHERE g.mail_domain_id = $1 AND m.deleted_at IS NULL AND `+sc.where("m.account_id", 2)+`
			 ORDER BY g.created_at DESC LIMIT 20`, append([]any{mailDomainID}, sc.args()...)...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (MailMigration, error) {
			var mm MailMigration
			return mm, r.Scan(&mm.ID, &mm.MailDomainID, &mm.MailboxID, &mm.Address, &mm.SourceHost, &mm.SourcePort,
				&mm.SourceTLS, &mm.SourceUser, &mm.Status, &mm.CopiedMessages, &mm.Error, &mm.CreatedAt, &mm.FinishedAt)
		})
		return err
	})
	return out, err
}
