package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/health"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

type Group struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Description string `json:"description"`
	Enabled bool `json:"enabled"`
	RotationStrategy string `json:"rotation_strategy"`
	StickyTTL time.Duration `json:"sticky_ttl"`
	LeastUsedWindow time.Duration `json:"least_used_window"`
	MaxConnections int `json:"max_connections"`
	ConnectTimeout time.Duration `json:"connect_timeout"`
	MaxAttempts int `json:"max_attempts"`
	HealthInterval time.Duration `json:"health_interval"`
	HealthTimeout time.Duration `json:"health_timeout"`
	FailureThreshold int `json:"failure_threshold"`
	RecoveryCooldown time.Duration `json:"recovery_cooldown"`
	RecoverySuccesses int `json:"recovery_successes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Credential struct {
	ID string
	GroupID string
	Username string
	PasswordHash string
	Label string
	Enabled bool
	ExpiresAt *time.Time
	GroupEnabled bool
}

type CredentialSummary struct {
	ID string `json:"id"`
	GroupID string `json:"group_id"`
	Username string `json:"username"`
	Label string `json:"label"`
	Enabled bool `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type GroupPolicy struct {
	RotationStrategy string
	StickyTTL time.Duration
	LeastUsedWindow time.Duration
	MaxConnections int
	ConnectTimeout time.Duration
	MaxAttempts int
	HealthInterval time.Duration
	HealthTimeout time.Duration
	FailureThreshold int
	RecoveryCooldown time.Duration
	RecoverySuccesses int
}

type ProxySummary struct {
	ID string `json:"id"`
	GroupID string `json:"group_id"`
	UpdatedAt time.Time `json:"-"`
	Protocol string `json:"protocol"`
	Host string `json:"host"`
	Port uint16 `json:"port"`
	Username string `json:"username"`
	Enabled bool `json:"enabled"`
	Weight int `json:"weight"`
	MaxConnections int `json:"max_connections"`
	HealthState string `json:"health_state"`
}


type ProxyUpdate struct {
	URI *string
	Enabled *bool
	Weight *int
	MaxConnections *int
	Tags *[]string
	Provider *string
	Region *string
	Notes *string
}

type ProxyRecord struct {
	ID string
	GroupID string
	Protocol string
	Host string
	Port uint16
	Username string
	Password string
	Enabled bool
	Weight int
	MaxConnections int
	TagsJSON string
	Provider string
	Region string
	Notes string
}

func newID() (string,error) {
	var b [16]byte
	if _,err:=rand.Read(b[:]);err!=nil{return "",err}
	b[6]=(b[6]&0x0f)|0x40
	b[8]=(b[8]&0x3f)|0x80
	encoded:=hex.EncodeToString(b[:])
	return encoded[:8]+"-"+encoded[8:12]+"-"+encoded[12:16]+"-"+encoded[16:20]+"-"+encoded[20:],nil
}

func (s *Store) SetSecretBox(box *security.SecretBox) { s.secretBox=box }

func (s *Store) CreateGroup(ctx context.Context,name,description string)(Group,error) {
	name=strings.TrimSpace(name)
	if name==""{return Group{},errors.New("group name is required")}
	id,err:=newID();if err!=nil{return Group{},err}
	now:=time.Now().UTC().Format(time.RFC3339Nano)
	_,err=s.db.ExecContext(ctx,"INSERT INTO groups(id,name,description,created_at,updated_at) VALUES(?,?,?,?,?)",id,name,description,now,now)
	if err!=nil{return Group{},fmt.Errorf("create group: %w",err)}
	return s.GetGroup(ctx,id)
}

func (s *Store) GetGroup(ctx context.Context,id string)(Group,error) {
	var g Group
	var enabled int
	var created,updated string
	var sticky,least,connect,healthInterval,healthTimeout,cooldown int64
	err:=s.db.QueryRowContext(ctx,"SELECT id,name,description,enabled,rotation_strategy,sticky_ttl_seconds,least_used_window_seconds,max_connections,connect_timeout_seconds,max_attempts,health_interval_seconds,health_timeout_seconds,failure_threshold,recovery_cooldown_seconds,recovery_successes,created_at,updated_at FROM groups WHERE id=?",id).Scan(
		&g.ID,&g.Name,&g.Description,&enabled,&g.RotationStrategy,&sticky,&least,&g.MaxConnections,&connect,&g.MaxAttempts,&healthInterval,&healthTimeout,&g.FailureThreshold,&cooldown,&g.RecoverySuccesses,&created,&updated)
	if err!=nil{return Group{},err}
	g.Enabled=enabled==1
	g.StickyTTL=time.Duration(sticky)*time.Second
	g.LeastUsedWindow=time.Duration(least)*time.Second
	g.ConnectTimeout=time.Duration(connect)*time.Second
	g.HealthInterval=time.Duration(healthInterval)*time.Second
	g.HealthTimeout=time.Duration(healthTimeout)*time.Second
	g.RecoveryCooldown=time.Duration(cooldown)*time.Second
	g.CreatedAt,_=time.Parse(time.RFC3339Nano,created)
	g.UpdatedAt,_=time.Parse(time.RFC3339Nano,updated)
	return g,nil
}

func (s *Store) SetGroupEnabled(ctx context.Context,id string,enabled bool) error {
	tx,err:=s.db.BeginTx(ctx,nil)
	if err!=nil{return err}
	defer tx.Rollback()
	result,err:=tx.ExecContext(ctx,"UPDATE groups SET enabled=?,updated_at=? WHERE id=?",boolInt(enabled),time.Now().UTC().Format(time.RFC3339Nano),id)
	if err!=nil{return err}
	n,_:=result.RowsAffected()
	if n==0{return sql.ErrNoRows}
	if enabled {
		if _,err:=tx.ExecContext(ctx,"UPDATE proxy_health SET state='unknown',consecutive_failures=0,consecutive_successes=0,cooldown_until=NULL WHERE proxy_id IN (SELECT id FROM upstream_proxies WHERE group_id=?)",id);err!=nil{return err}
	}
	return tx.Commit()
}

func (s *Store) CreateCredential(ctx context.Context,groupID,username,passwordHash,label string)(Credential,error) {
	username=strings.TrimSpace(username)
	if groupID==""||username==""||passwordHash==""{return Credential{},errors.New("group ID, username, and password hash are required")}
	id,err:=newID();if err!=nil{return Credential{},err}
	now:=time.Now().UTC().Format(time.RFC3339Nano)
	_,err=s.db.ExecContext(ctx,"INSERT INTO inbound_credentials(id,group_id,username,password_hash,label,created_at) SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM groups WHERE id=? AND enabled=1)",id,groupID,username,passwordHash,label,now,groupID)
	if err!=nil{return Credential{},fmt.Errorf("create inbound credential: %w",err)}
	return s.CredentialByUsername(ctx,username)
}

func (s *Store) CredentialByUsername(ctx context.Context,username string)(Credential,error) {
	var c Credential
	var enabled,groupEnabled int
	var expires sql.NullString
	err:=s.db.QueryRowContext(ctx,"SELECT c.id,c.group_id,c.username,c.password_hash,c.label,c.enabled,c.expires_at,g.enabled FROM inbound_credentials c JOIN groups g ON g.id=c.group_id WHERE c.username=?",username).Scan(
		&c.ID,&c.GroupID,&c.Username,&c.PasswordHash,&c.Label,&enabled,&expires,&groupEnabled)
	if err!=nil{return Credential{},err}
	c.Enabled=enabled==1
	c.GroupEnabled=groupEnabled==1
	if expires.Valid{if t,e:=time.Parse(time.RFC3339Nano,expires.String);e==nil{c.ExpiresAt=&t}}
	return c,nil
}

func (s *Store) MarkCredentialUsed(ctx context.Context,id string) error {
	_,err:=s.db.ExecContext(ctx,"UPDATE inbound_credentials SET last_used_at=? WHERE id=?",time.Now().UTC().Format(time.RFC3339Nano),id)
	return err
}

func (s *Store) CreateProxy(ctx context.Context,p ProxyRecord)(string,error) {
	if p.GroupID==""||p.Host==""||p.Port==0{return "",errors.New("group, host, and valid port are required")}
	if strings.ContainsAny(p.Host,"\x00\r\n\t /") { return "",errors.New("proxy host contains invalid characters") }
	p.Protocol=strings.ToLower(p.Protocol)
	if p.Protocol!="socks5"&&p.Protocol!="http"&&p.Protocol!="https"{return "",upstream.ErrUnsupportedScheme}
	if p.Weight<0||p.Weight>1000000{return "",errors.New("proxy weight is outside allowed range")}
	if p.MaxConnections<0||p.MaxConnections>1000000{return "",errors.New("proxy connection limit is outside allowed range")}
	var encrypted []byte
	var err error
	if p.Password!=""{
		if s.secretBox==nil{return "",errors.New("secret encryption is not configured")}
		encrypted,err=s.secretBox.Encrypt([]byte(p.Password))
		if err!=nil{return "",err}
	}
	if p.TagsJSON==""{p.TagsJSON="[]"}
	var tags []string
	if err:=json.Unmarshal([]byte(p.TagsJSON),&tags);err!=nil{return "",errors.New("proxy tags must be a JSON string array")}
	id,err:=newID();if err!=nil{return "",err}
	now:=time.Now().UTC().Format(time.RFC3339Nano)
	tx,err:=s.db.BeginTx(ctx,nil)
	if err!=nil{return "",err}
	defer tx.Rollback()
	var groupEnabled int
	if err:=tx.QueryRowContext(ctx,"SELECT enabled FROM groups WHERE id=?",p.GroupID).Scan(&groupEnabled);err!=nil{return "",err}
	if groupEnabled!=1{return "",errors.New("cannot add upstream to a disabled group")}
	_,err=tx.ExecContext(ctx,"INSERT INTO upstream_proxies(id,group_id,protocol,host,port,auth_username,auth_password_ciphertext,enabled,weight,max_connections,tags_json,provider,region,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		id,p.GroupID,p.Protocol,p.Host,int(p.Port),p.Username,encrypted,boolInt(p.Enabled),p.Weight,p.MaxConnections,p.TagsJSON,p.Provider,p.Region,p.Notes,now,now)
	if err!=nil{return "",fmt.Errorf("create upstream proxy: %w",err)}
	if _,err=tx.ExecContext(ctx,"INSERT INTO proxy_health(proxy_id,state) VALUES(?, 'unknown')",id);err!=nil{return "",err}
	if err=tx.Commit();err!=nil{return "",err}
	return id,nil
}


// CreateProxies inserts a batch in one transaction. Any invalid record or duplicate
// aborts the entire batch, so callers never observe a partially imported pool.
func (s *Store) CreateProxies(ctx context.Context, records []ProxyRecord) ([]string, error) {
	if len(records) == 0 || len(records) > 500 {
		return nil, errors.New("proxy batch must contain between 1 and 500 records")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return nil, err }
	defer tx.Rollback()

	groupID := records[0].GroupID
	if groupID == "" { return nil, errors.New("group ID is required") }
	var groupEnabled int
	if err := tx.QueryRowContext(ctx, "SELECT enabled FROM groups WHERE id=?", groupID).Scan(&groupEnabled); err != nil { return nil, err }
	if groupEnabled != 1 { return nil, errors.New("cannot add upstream to a disabled group") }

	ids := make([]string, 0, len(records))
	seen := make(map[string]bool, len(records))
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, p := range records {
		if p.GroupID != groupID { return nil, errors.New("all imported proxies must belong to the same group") }
		if p.GroupID == "" || p.Host == "" || p.Port == 0 { return nil, errors.New("group, host, and valid port are required") }
		if strings.ContainsAny(p.Host, "\x00\r\n\t /") { return nil, errors.New("proxy host contains invalid characters") }
		p.Protocol = strings.ToLower(p.Protocol)
		if p.Protocol != "socks5" && p.Protocol != "http" && p.Protocol != "https" { return nil, upstream.ErrUnsupportedScheme }
		if p.Weight < 0 || p.Weight > 1000000 || p.MaxConnections < 0 || p.MaxConnections > 1000000 { return nil, errors.New("proxy limits are outside allowed range") }
		key := p.Protocol + "|" + strings.ToLower(p.Host) + "|" + fmt.Sprint(p.Port) + "|" + p.Username
		if seen[key] { return nil, errors.New("duplicate proxy in import batch") }
		seen[key] = true
		var existing int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM upstream_proxies WHERE group_id=? AND protocol=? AND lower(host)=lower(?) AND port=? AND auth_username=?", groupID, p.Protocol, p.Host, int(p.Port), p.Username).Scan(&existing)
		if err == nil { return nil, errors.New("proxy already exists in group") }
		if !errors.Is(err, sql.ErrNoRows) { return nil, err }

		var encrypted []byte
		if p.Password != "" {
			if s.secretBox == nil { return nil, errors.New("secret encryption is not configured") }
			encrypted, err = s.secretBox.Encrypt([]byte(p.Password))
			if err != nil { return nil, err }
		}
		if p.TagsJSON == "" { p.TagsJSON = "[]" }
		var tags []string
		if err := json.Unmarshal([]byte(p.TagsJSON), &tags); err != nil { return nil, errors.New("proxy tags must be a JSON string array") }
		id, err := newID()
		if err != nil { return nil, err }
		_, err = tx.ExecContext(ctx, "INSERT INTO upstream_proxies(id,group_id,protocol,host,port,auth_username,auth_password_ciphertext,enabled,weight,max_connections,tags_json,provider,region,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
			id, groupID, p.Protocol, p.Host, int(p.Port), p.Username, encrypted, boolInt(p.Enabled), p.Weight, p.MaxConnections, p.TagsJSON, p.Provider, p.Region, p.Notes, now, now)
		if err != nil { return nil, fmt.Errorf("insert imported proxy: %w", err) }
		if _, err = tx.ExecContext(ctx, "INSERT INTO proxy_health(proxy_id,state) VALUES(?, 'unknown')", id); err != nil { return nil, err }
		ids = append(ids, id)
	}
	if err := tx.Commit(); err != nil { return nil, err }
	return ids, nil
}

// ListGroupProxies implements rotation.CandidateSource and rechecks group ownership.
func (s *Store) ListGroupProxies(ctx context.Context,groupID string,window time.Duration)([]upstream.Proxy,error) {
	if groupID==""{return nil,errors.New("group ID is required")}
	if window<=0{window=15*time.Minute}
	cutoff:=formatSortableTime(time.Now().Add(-window))
	rows,err:=s.db.QueryContext(ctx,"SELECT p.id,p.group_id,p.protocol,p.host,p.port,p.auth_username,p.auth_password_ciphertext,p.enabled,p.weight,p.max_connections,COALESCE(h.state,'unknown'),(SELECT COUNT(*) FROM proxy_selection_events e WHERE e.group_id=p.group_id AND e.proxy_id=p.id AND e.selected_at>=?) FROM upstream_proxies p JOIN groups g ON g.id=p.group_id LEFT JOIN proxy_health h ON h.proxy_id=p.id WHERE p.group_id=? AND g.enabled=1 ORDER BY p.id",cutoff,groupID)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]upstream.Proxy,0)
	for rows.Next(){
		var p upstream.Proxy
		var port,enabled,weight,maxConnections int
		var encrypted []byte
		var healthState string
		var selections int64
		if err:=rows.Scan(&p.ID,&p.GroupID,&p.Protocol,&p.Host,&port,&p.Username,&encrypted,&enabled,&weight,&maxConnections,&healthState,&selections);err!=nil{return nil,err}
		p.Port=uint16(port)
		p.Enabled=enabled==1
		p.Weight=weight
		p.MaxConnections=maxConnections
		p.SelectionsInWindow=selections
		p.Healthy=healthState=="healthy"||healthState=="degraded"
		p.Quarantined=healthState=="quarantined"||healthState=="unhealthy"
		if len(encrypted)>0{
			if s.secretBox==nil{return nil,errors.New("secret decryption key is not configured")}
			plain,err:=s.secretBox.Decrypt(encrypted)
			if err!=nil{return nil,err}
			p.Password=string(plain)
			clear(plain)
		}
		out=append(out,p)
	}
	if err:=rows.Err();err!=nil{return nil,err}
	return out,nil
}

func (s *Store) RecordSelection(ctx context.Context,groupID,proxyID,result,failureCategory string)error{
	_,err:=s.db.ExecContext(ctx,"INSERT INTO proxy_selection_events(group_id,proxy_id,selected_at,result,failure_category) VALUES(?,?,?,?,?)",groupID,proxyID,formatSortableTime(time.Now()),result,failureCategory)
	return err
}

// RecordSelectionDetailed persists one upstream establishment attempt. The
// duration excludes client-side relay time and never stores destination data.
func (s *Store) RecordSelectionDetailed(ctx context.Context, groupID, proxyID, chainID string, result, failureCategory string, duration time.Duration, attempt int) error {
	if groupID == "" || proxyID == "" { return errors.New("selection event requires group and proxy IDs") }
	if result != "connected" && result != "failed" { return errors.New("invalid selection result") }
	if duration < 0 { duration = 0 }
	if duration > 10*time.Minute { duration = 10*time.Minute }
	if attempt < 1 { attempt = 1 }
	_, err := s.db.ExecContext(ctx, "INSERT INTO proxy_selection_events(group_id,proxy_id,selected_at,result,failure_category,duration_ms,attempt_number,attempt_chain_id) VALUES(?,?,?,?,?,?,?,?)",
		groupID, proxyID, formatSortableTime(time.Now()), result, failureCategory, duration.Milliseconds(), attempt, chainID)
	return err
}

// UpstreamAttemptCompleted implements upstream.AttemptMetricsObserver.
func (s *Store) UpstreamAttemptCompleted(ctx context.Context, groupID, proxyID, chainID string, attempt int, result, failureCategory string, duration time.Duration) {
	// A timed-out CONNECT may cancel its request context just before this
	// callback. Preserve telemetry without allowing a stalled DB write to
	// block connection handling indefinitely.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = s.RecordSelectionDetailed(writeCtx, groupID, proxyID, chainID, result, failureCategory, duration, attempt)
}

func boolInt(value bool)int{if value{return 1};return 0}

func formatSortableTime(value time.Time)string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func ParseProxyRecord(raw,groupID string)(ProxyRecord,error){
	p,err:=upstream.ParseProxyURL(raw);if err!=nil{return ProxyRecord{},err}
	return ProxyRecord{GroupID:groupID,Protocol:p.Protocol,Host:p.Host,Port:p.Port,Username:p.Username,Password:p.Password,Enabled:true,Weight:1},nil
}


func (s *Store) ListGroups(ctx context.Context)([]Group,error) {
	rows,err:=s.db.QueryContext(ctx,"SELECT id FROM groups ORDER BY name")
	if err!=nil{return nil,err}
	ids:=make([]string,0)
	for rows.Next(){
		var id string
		if err:=rows.Scan(&id);err!=nil{_ = rows.Close();return nil,err}
		ids=append(ids,id)
	}
	if err:=rows.Err();err!=nil{_ = rows.Close();return nil,err}
	if err:=rows.Close();err!=nil{return nil,err}
	out:=make([]Group,0,len(ids))
	for _,id:=range ids{
		g,err:=s.GetGroup(ctx,id);if err!=nil{return nil,err}
		out=append(out,g)
	}
	return out,nil
}

func (s *Store) UpdateGroupPolicy(ctx context.Context,id string,p GroupPolicy)error {
	switch p.RotationStrategy {
	case "round_robin","random","weighted","least_connections","least_used","sticky":
	default:return errors.New("unsupported rotation strategy")
	}
	if p.StickyTTL<time.Second||p.StickyTTL>24*time.Hour{return errors.New("sticky TTL must be between 1 second and 24 hours")}
	if p.LeastUsedWindow<time.Minute||p.LeastUsedWindow>7*24*time.Hour{return errors.New("least-used window must be between 1 minute and 7 days")}
	if p.MaxConnections<0||p.MaxConnections>1000000{return errors.New("invalid group connection limit")}
	if p.ConnectTimeout<time.Second||p.ConnectTimeout>2*time.Minute{return errors.New("connect timeout must be between 1 second and 2 minutes")}
	if p.MaxAttempts<1||p.MaxAttempts>10{return errors.New("upstream attempts must be between 1 and 10")}
	if p.HealthInterval<5*time.Second||p.HealthInterval>24*time.Hour{return errors.New("health interval must be between 5 seconds and 24 hours")}
	if p.HealthTimeout<time.Second||p.HealthTimeout>time.Minute{return errors.New("health timeout must be between 1 second and 1 minute")}
	if p.FailureThreshold<1||p.FailureThreshold>20{return errors.New("failure threshold must be between 1 and 20")}
	if p.RecoveryCooldown<5*time.Second||p.RecoveryCooldown>24*time.Hour{return errors.New("recovery cooldown must be between 5 seconds and 24 hours")}
	if p.RecoverySuccesses<1||p.RecoverySuccesses>10{return errors.New("recovery successes must be between 1 and 10")}
	result,err:=s.db.ExecContext(ctx,"UPDATE groups SET rotation_strategy=?,sticky_ttl_seconds=?,least_used_window_seconds=?,max_connections=?,connect_timeout_seconds=?,max_attempts=?,health_interval_seconds=?,health_timeout_seconds=?,failure_threshold=?,recovery_cooldown_seconds=?,recovery_successes=?,updated_at=? WHERE id=?",
		p.RotationStrategy,int(p.StickyTTL.Seconds()),int(p.LeastUsedWindow.Seconds()),p.MaxConnections,int(p.ConnectTimeout.Seconds()),p.MaxAttempts,int(p.HealthInterval.Seconds()),int(p.HealthTimeout.Seconds()),p.FailureThreshold,int(p.RecoveryCooldown.Seconds()),p.RecoverySuccesses,time.Now().UTC().Format(time.RFC3339Nano),id)
	if err!=nil{return err}
	n,_:=result.RowsAffected();if n==0{return sql.ErrNoRows}
	return nil
}

func (s *Store) SetCredentialEnabled(ctx context.Context,id string,enabled bool)error {
	result,err:=s.db.ExecContext(ctx,"UPDATE inbound_credentials SET enabled=? WHERE id=?",boolInt(enabled),id)
	if err!=nil{return err}
	n,_:=result.RowsAffected();if n==0{return sql.ErrNoRows}
	return nil
}

func (s *Store) DeleteCredential(ctx context.Context,id string)error {
	result,err:=s.db.ExecContext(ctx,"DELETE FROM inbound_credentials WHERE id=?",id)
	if err!=nil{return err}
	n,_:=result.RowsAffected();if n==0{return sql.ErrNoRows}
	return nil
}

func (s *Store) ListGroupProxiesSummary(ctx context.Context,groupID string)([]ProxySummary,error) {
	rows,err:=s.db.QueryContext(ctx,"SELECT p.id,p.group_id,p.protocol,p.host,p.port,p.auth_username,p.enabled,p.weight,p.max_connections,COALESCE(h.state,'unknown'),p.updated_at FROM upstream_proxies p LEFT JOIN proxy_health h ON h.proxy_id=p.id WHERE p.group_id=? ORDER BY p.id",groupID)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]ProxySummary,0)
	for rows.Next(){
		var p ProxySummary
		var port,enabled int
		var updated string
		if err:=rows.Scan(&p.ID,&p.GroupID,&p.Protocol,&p.Host,&port,&p.Username,&enabled,&p.Weight,&p.MaxConnections,&p.HealthState,&updated);err!=nil{return nil,err}
		p.Port=uint16(port);p.Enabled=enabled==1
		p.UpdatedAt,_=time.Parse(time.RFC3339Nano,updated)
		out=append(out,p)
	}
	return out,rows.Err()
}

func (s *Store) SetProxyEnabled(ctx context.Context,id string,enabled bool)error {
	tx,err:=s.db.BeginTx(ctx,nil)
	if err!=nil{return err}
	defer tx.Rollback()
	result,err:=tx.ExecContext(ctx,"UPDATE upstream_proxies SET enabled=?,updated_at=? WHERE id=?",boolInt(enabled),time.Now().UTC().Format(time.RFC3339Nano),id)
	if err!=nil{return err}
	n,_:=result.RowsAffected();if n==0{return sql.ErrNoRows}
	if enabled {
		if _,err:=tx.ExecContext(ctx,"UPDATE proxy_health SET state='unknown',consecutive_failures=0,consecutive_successes=0,cooldown_until=NULL WHERE proxy_id=?",id);err!=nil{return err}
	}
	return tx.Commit()
}

func (s *Store) DeleteProxy(ctx context.Context,id string)error {
	result,err:=s.db.ExecContext(ctx,"DELETE FROM upstream_proxies WHERE id=?",id)
	if err!=nil{return err}
	n,_:=result.RowsAffected();if n==0{return sql.ErrNoRows}
	return nil
}


func (s *Store) SaveHealthSnapshot(ctx context.Context,snapshot health.Snapshot)error {
	if snapshot.GroupID==""||snapshot.ProxyID==""{return errors.New("health snapshot requires group and proxy IDs")}
	var lastCheck,lastSuccess,cooldown any
	if !snapshot.LastCheck.IsZero(){lastCheck=snapshot.LastCheck.UTC().Format(time.RFC3339Nano)}
	if !snapshot.LastSuccess.IsZero(){lastSuccess=snapshot.LastSuccess.UTC().Format(time.RFC3339Nano)}
	if !snapshot.CooldownUntil.IsZero(){cooldown=snapshot.CooldownUntil.UTC().Format(time.RFC3339Nano)}
	_,err:=s.db.ExecContext(ctx,"INSERT INTO proxy_health(proxy_id,state,consecutive_failures,consecutive_successes,last_check_at,last_success_at,cooldown_until,failure_category,diagnostic) SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM upstream_proxies WHERE id=? AND group_id=?) ON CONFLICT(proxy_id) DO UPDATE SET state=excluded.state,consecutive_failures=excluded.consecutive_failures,consecutive_successes=excluded.consecutive_successes,last_check_at=excluded.last_check_at,last_success_at=excluded.last_success_at,cooldown_until=excluded.cooldown_until,failure_category=excluded.failure_category,diagnostic=excluded.diagnostic",
		snapshot.ProxyID,string(snapshot.State),snapshot.ConsecutiveFailures,snapshot.ConsecutiveSuccesses,lastCheck,lastSuccess,cooldown,snapshot.FailureCategory,snapshot.Diagnostic,snapshot.ProxyID,snapshot.GroupID)
	return err
}

func (s *Store) UpstreamAttemptFailed(ctx context.Context,groupID,proxyID string,attemptErr error) {
	category:="upstream_connect"
	if attemptErr!=nil {
		if errors.Is(attemptErr,upstream.ErrProxyAuth){category="upstream_authentication"}
	}
	_ = s.RecordSelection(ctx,groupID,proxyID,"failed",category)
}

func (s *Store) UpstreamAttemptSucceeded(ctx context.Context,groupID,proxyID string) {
	_ = s.RecordSelection(ctx,groupID,proxyID,"connected","")
}


func (s *Store) LoadGroupHealth(ctx context.Context,groupID string)([]health.Snapshot,error) {
	rows,err:=s.db.QueryContext(ctx,"SELECT p.group_id,h.proxy_id,h.state,h.consecutive_failures,h.consecutive_successes,h.last_check_at,h.last_success_at,h.cooldown_until,h.failure_category,h.diagnostic FROM proxy_health h JOIN upstream_proxies p ON p.id=h.proxy_id WHERE p.group_id=? ORDER BY h.proxy_id",groupID)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]health.Snapshot,0)
	for rows.Next(){
		var item health.Snapshot
		var lastCheck,lastSuccess,cooldown sql.NullString
		if err:=rows.Scan(&item.GroupID,&item.ProxyID,&item.State,&item.ConsecutiveFailures,&item.ConsecutiveSuccesses,&lastCheck,&lastSuccess,&cooldown,&item.FailureCategory,&item.Diagnostic);err!=nil{return nil,err}
		if lastCheck.Valid{item.LastCheck,_=time.Parse(time.RFC3339Nano,lastCheck.String)}
		if lastSuccess.Valid{item.LastSuccess,_=time.Parse(time.RFC3339Nano,lastSuccess.String)}
		if cooldown.Valid{item.CooldownUntil,_=time.Parse(time.RFC3339Nano,cooldown.String)}
		out=append(out,item)
	}
	return out,rows.Err()
}


func (s *Store) ListHealthGroups(ctx context.Context)([]health.GroupConfig,error) {
	rows,err:=s.db.QueryContext(ctx,"SELECT id,enabled,least_used_window_seconds,health_interval_seconds,health_timeout_seconds,failure_threshold,recovery_cooldown_seconds,recovery_successes FROM groups ORDER BY id")
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]health.GroupConfig,0)
	for rows.Next(){
		var item health.GroupConfig
		var enabled int
		var least,interval,timeout,cooldown int64
		if err:=rows.Scan(&item.ID,&enabled,&least,&interval,&timeout,&item.FailureThreshold,&cooldown,&item.RecoverySuccesses);err!=nil{return nil,err}
		item.Enabled=enabled==1
		item.LeastUsedWindow=time.Duration(least)*time.Second
		item.HealthInterval=time.Duration(interval)*time.Second
		item.HealthTimeout=time.Duration(timeout)*time.Second
		item.RecoveryCooldown=time.Duration(cooldown)*time.Second
		out=append(out,item)
	}
	return out,rows.Err()
}


func (s *Store) ListGroupCredentials(ctx context.Context,groupID string)([]CredentialSummary,error) {
	rows,err:=s.db.QueryContext(ctx,"SELECT id,group_id,username,label,enabled,created_at,last_used_at,expires_at FROM inbound_credentials WHERE group_id=? ORDER BY created_at DESC",groupID)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]CredentialSummary,0)
	for rows.Next(){
		var item CredentialSummary
		var enabled int
		var created string
		var lastUsed,expires sql.NullString
		if err:=rows.Scan(&item.ID,&item.GroupID,&item.Username,&item.Label,&enabled,&created,&lastUsed,&expires);err!=nil{return nil,err}
		item.Enabled=enabled==1
		item.CreatedAt,_=time.Parse(time.RFC3339Nano,created)
		if lastUsed.Valid{if parsed,e:=time.Parse(time.RFC3339Nano,lastUsed.String);e==nil{item.LastUsedAt=&parsed}}
		if expires.Valid{if parsed,e:=time.Parse(time.RFC3339Nano,expires.String);e==nil{item.ExpiresAt=&parsed}}
		out=append(out,item)
	}
	return out,rows.Err()
}

func (s *Store) RotateCredentialSecret(ctx context.Context,id,passwordHash string)error {
	if passwordHash==""{return errors.New("password hash is required")}
	result,err:=s.db.ExecContext(ctx,"UPDATE inbound_credentials SET password_hash=? WHERE id=?",passwordHash,id)
	if err!=nil{return err}
	n,_:=result.RowsAffected();if n==0{return sql.ErrNoRows}
	return nil
}


func (s *Store) ValidateSecrets(ctx context.Context)error {
	rows,err:=s.db.QueryContext(ctx,"SELECT id,auth_password_ciphertext FROM upstream_proxies WHERE auth_password_ciphertext IS NOT NULL AND length(auth_password_ciphertext)>0")
	if err!=nil{return err}
	defer rows.Close()
	for rows.Next(){
		var id string
		var encrypted []byte
		if err:=rows.Scan(&id,&encrypted);err!=nil{return err}
		if s.secretBox==nil{return errors.New("upstream secrets exist but encryption key is not configured")}
		plain,err:=s.secretBox.Decrypt(encrypted)
		if err!=nil{return fmt.Errorf("stored upstream secret for proxy %s cannot be decrypted",id)}
		clear(plain)
	}
	return rows.Err()
}


func (s *Store) PruneSelectionEvents(ctx context.Context,retention time.Duration)(int64,error) {
	if retention<24*time.Hour{retention=30*24*time.Hour}
	result,err:=s.db.ExecContext(ctx,"DELETE FROM proxy_selection_events WHERE selected_at<?",formatSortableTime(time.Now().Add(-retention)))
	if err!=nil{return 0,err}
	return result.RowsAffected()
}


// GetProxyForProbe loads one proxy, including its decrypted upstream secret,
// for an explicit operator-triggered connectivity test. Callers must never
// serialize the returned upstream.Proxy value.
func (s *Store) GetProxyForProbe(ctx context.Context, id string) (upstream.Proxy, error) {
	var p upstream.Proxy
	var port, enabled, weight, maxConnections int
	var encrypted []byte
	err := s.db.QueryRowContext(ctx, `SELECT id,group_id,protocol,host,port,auth_username,
		auth_password_ciphertext,enabled,weight,max_connections
		FROM upstream_proxies WHERE id=?`, id).Scan(
		&p.ID, &p.GroupID, &p.Protocol, &p.Host, &port, &p.Username,
		&encrypted, &enabled, &weight, &maxConnections,
	)
	if err != nil {
		return upstream.Proxy{}, err
	}
	p.Port = uint16(port)
	p.Enabled = enabled == 1
	p.Weight = weight
	p.MaxConnections = maxConnections
	if len(encrypted) > 0 {
		if s.secretBox == nil {
			return upstream.Proxy{}, errors.New("secret decryption key is not configured")
		}
		plain, err := s.secretBox.Decrypt(encrypted)
		if err != nil {
			return upstream.Proxy{}, errors.New("upstream secret could not be decrypted")
		}
		p.Password = string(plain)
		clear(plain)
	}
	return p, nil
}


// UpdateProxy applies only fields explicitly supplied by an authenticated
// management request. Endpoint replacement keeps the proxy in its current group.
func (s *Store) UpdateProxy(ctx context.Context, id string, update ProxyUpdate) error {
	var groupID string
	if err := s.db.QueryRowContext(ctx, "SELECT group_id FROM upstream_proxies WHERE id=?", id).Scan(&groupID); err != nil {
		return err
	}
	sets := make([]string, 0, 10)
	args := make([]any, 0, 11)
	if update.URI != nil {
		record, err := ParseProxyRecord(*update.URI, groupID)
		if err != nil { return err }
		if record.Host == "" || record.Port == 0 || strings.ContainsAny(record.Host, "\x00\r\n\t /") {
			return errors.New("invalid proxy endpoint")
		}
		var encrypted []byte
		if record.Password != "" {
			if s.secretBox == nil { return errors.New("secret encryption is not configured") }
			encrypted, err = s.secretBox.Encrypt([]byte(record.Password))
			if err != nil { return err }
		}
		sets = append(sets, "protocol=?", "host=?", "port=?", "auth_username=?", "auth_password_ciphertext=?")
		args = append(args, record.Protocol, record.Host, int(record.Port), record.Username, encrypted)
	}
	if update.Enabled != nil {
		sets = append(sets, "enabled=?")
		args = append(args, boolInt(*update.Enabled))
	}
	if update.Weight != nil {
		if *update.Weight < 0 || *update.Weight > 1000000 { return errors.New("proxy weight is outside allowed range") }
		sets = append(sets, "weight=?")
		args = append(args, *update.Weight)
	}
	if update.MaxConnections != nil {
		if *update.MaxConnections < 0 || *update.MaxConnections > 1000000 { return errors.New("proxy connection limit is outside allowed range") }
		sets = append(sets, "max_connections=?")
		args = append(args, *update.MaxConnections)
	}
	if update.Tags != nil {
		encoded, err := json.Marshal(*update.Tags)
		if err != nil { return err }
		sets = append(sets, "tags_json=?")
		args = append(args, string(encoded))
	}
	for _, field := range []struct{name string; value *string}{
		{"provider", update.Provider}, {"region", update.Region}, {"notes", update.Notes},
	} {
		if field.value != nil {
			sets = append(sets, field.name+"=?")
			args = append(args, strings.TrimSpace(*field.value))
		}
	}
	if len(sets) == 0 { return errors.New("at least one proxy field must be supplied") }
	sets = append(sets, "updated_at=?")
	args = append(args, time.Now().UTC().Format(time.RFC3339Nano), id)
	result, err := s.db.ExecContext(ctx, "UPDATE upstream_proxies SET "+strings.Join(sets, ",")+" WHERE id=?", args...)
	if err != nil { return err }
	changed, err := result.RowsAffected()
	if err != nil { return err }
	if changed == 0 { return sql.ErrNoRows }
	if update.URI != nil || (update.Enabled != nil && *update.Enabled) {
		_, err = s.db.ExecContext(ctx, "UPDATE proxy_health SET state='unknown',consecutive_failures=0,consecutive_successes=0,cooldown_until=NULL WHERE proxy_id=?", id)
	}
	return err
}


// PruneAuditEvents removes old audit metadata while preserving a minimum
// seven-day investigation window.
func (s *Store) PruneAuditEvents(ctx context.Context, retention time.Duration) (int64, error) {
	if retention < 7*24*time.Hour { retention = 90*24*time.Hour }
	cutoff := time.Now().UTC().Add(-retention).Format(time.RFC3339Nano)
	result, err := s.db.ExecContext(ctx, "DELETE FROM audit_events WHERE occurred_at<?", cutoff)
	if err != nil { return 0, err }
	return result.RowsAffected()
}
