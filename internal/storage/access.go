package storage

import (
	"errors"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func (s *Store) CreateAccessToken(item domain.AccessToken, tokenHash string) error {
	if item.ID == "" || item.Name == "" || tokenHash == "" {
		return errors.New("token ID, name and hash are required")
	}
	if item.Role != "operator" && item.Role != "viewer" {
		return errors.New("role must be operator or viewer")
	}
	if len(item.AgentIDs)+len(item.CertificateIDs)+len(item.DomainIDs) > 100 {
		return errors.New("access token scope cannot exceed 100 resources")
	}
	expires := ""
	if item.ExpiresAt != nil {
		expires = item.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec("INSERT INTO access_tokens(id,name,role,token_hash,created_at,expires_at) VALUES(?,?,?,?,?,?)",
		item.ID, item.Name, item.Role, tokenHash, item.CreatedAt.UTC().Format(time.RFC3339Nano), expires)
	if err != nil {
		return err
	}
	for _, id := range item.AgentIDs {
		if id == "" {
			return errors.New("agent scope IDs cannot be empty")
		}
		if _, err = tx.Exec("INSERT INTO access_token_scopes(token_id,scope_type,resource_id) VALUES(?,'agent',?)", item.ID, id); err != nil {
			return err
		}
	}
	for _, id := range item.CertificateIDs {
		if id == "" {
			return errors.New("certificate scope IDs cannot be empty")
		}
		if _, err = tx.Exec("INSERT INTO access_token_scopes(token_id,scope_type,resource_id) VALUES(?,'certificate',?)", item.ID, id); err != nil {
			return err
		}
	}
	for _, id := range item.DomainIDs {
		if id == "" {
			return errors.New("domain scope IDs cannot be empty")
		}
		if _, err = tx.Exec("INSERT INTO access_token_scopes(token_id,scope_type,resource_id) VALUES(?,'domain',?)", item.ID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) AuthenticateAccessToken(tokenHash string, now time.Time) (domain.AccessToken, error) {
	var item domain.AccessToken
	var created, expires, lastUsed string
	nowText := now.UTC().Format(time.RFC3339Nano)
	err := s.db.QueryRow("SELECT id,name,role,created_at,expires_at,last_used_at FROM access_tokens WHERE token_hash=? AND revoked_at='' AND (expires_at='' OR expires_at>?)", tokenHash, nowText).
		Scan(&item.ID, &item.Name, &item.Role, &created, &expires, &lastUsed)
	if err != nil {
		return item, err
	}
	item.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return item, err
	}
	item.ExpiresAt = parseOptionalTime(expires)
	item.LastUsedAt = parseOptionalTime(lastUsed)
	item.AgentIDs, item.CertificateIDs, item.DomainIDs, err = s.ListAccessTokenScopes(item.ID)
	if err != nil {
		return item, err
	}
	item.Scoped = len(item.AgentIDs)+len(item.CertificateIDs)+len(item.DomainIDs) > 0
	_, err = s.db.Exec("UPDATE access_tokens SET last_used_at=? WHERE id=?", nowText, item.ID)
	return item, err
}

func (s *Store) ListAccessTokenScopes(tokenID string) ([]string, []string, []string, error) {
	rows, err := s.db.Query("SELECT scope_type,resource_id FROM access_token_scopes WHERE token_id=? ORDER BY scope_type,resource_id", tokenID)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	agents := make([]string, 0)
	certificates := make([]string, 0)
	domains := make([]string, 0)
	for rows.Next() {
		var kind, id string
		if err := rows.Scan(&kind, &id); err != nil {
			return nil, nil, nil, err
	}
		if kind == "agent" {
			agents = append(agents, id)
		} else if kind == "certificate" {
			certificates = append(certificates, id)
		} else if kind == "domain" {
			domains = append(domains, id)
		}
	}
	return agents, certificates, domains, rows.Err()
}

func (s *Store) ListAccessTokens() ([]domain.AccessToken, error) {
	rows, err := s.db.Query("SELECT id,name,role,created_at,expires_at,last_used_at,revoked_at FROM access_tokens ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	items := make([]domain.AccessToken, 0)
	for rows.Next() {
		var item domain.AccessToken
		var created, expires, lastUsed, revoked string
		if err = rows.Scan(&item.ID, &item.Name, &item.Role, &created, &expires, &lastUsed, &revoked); err != nil {
			rows.Close()
			return nil, err
		}
		item.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			rows.Close()
			return nil, err
		}
		item.ExpiresAt = parseOptionalTime(expires)
		item.LastUsedAt = parseOptionalTime(lastUsed)
		item.RevokedAt = parseOptionalTime(revoked)
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	for i := range items {
		items[i].AgentIDs, items[i].CertificateIDs, items[i].DomainIDs, err = s.ListAccessTokenScopes(items[i].ID)
		if err != nil {
			return nil, err
		}
		items[i].Scoped = len(items[i].AgentIDs)+len(items[i].CertificateIDs)+len(items[i].DomainIDs) > 0
	}
	return items, nil
}

func (s *Store) RevokeAccessToken(id string,now time.Time)(bool,error){
	result,err:=s.db.Exec("UPDATE access_tokens SET revoked_at=? WHERE id=? AND revoked_at=''",now.UTC().Format(time.RFC3339Nano),id)
	if err!=nil{return false,err};n,err:=result.RowsAffected();return n==1,err
}

type AuditEntry struct {
	ID string `json:"id"`
	Actor string `json:"actor"`
	Action string `json:"action"`
	Resource string `json:"resource"`
	Result string `json:"result"`
	CreatedAt time.Time `json:"createdAt"`
}

func (s *Store) WriteAudit(actor,action,resource,result string,now time.Time) error {
	_,err:=s.db.Exec("INSERT INTO audit_logs(id,actor,action,resource,result,created_at) VALUES(lower(hex(randomblob(16))),?,?,?,?,?)",actor,action,resource,result,now.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) ListAuditLogs(limit int)([]AuditEntry,error){
	if limit<=0||limit>500{limit=100}
	rows,err:=s.db.Query("SELECT id,actor,action,resource,result,created_at FROM audit_logs ORDER BY created_at DESC LIMIT ?",limit)
	if err!=nil{return nil,err};defer rows.Close()
	items:=make([]AuditEntry,0)
	for rows.Next(){var item AuditEntry;var created string
		if err=rows.Scan(&item.ID,&item.Actor,&item.Action,&item.Resource,&item.Result,&created);err!=nil{return nil,err}
		item.CreatedAt,err=time.Parse(time.RFC3339Nano,created);if err!=nil{return nil,err};items=append(items,item)}
	return items,rows.Err()
}
