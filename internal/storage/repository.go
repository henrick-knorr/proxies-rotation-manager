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

	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

type Group struct {
	ID string
	Name string
	Description string
	Enabled bool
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
	CreatedAt time.Time
	UpdatedAt time.Time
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
	result,err:=s.db.ExecContext(ctx,"UPDATE groups SET enabled=?,updated_at=? WHERE id=?",boolInt(enabled),time.Now().UTC().Format(time.RFC3339Nano),id)
	if err!=nil{return err}
	n,_:=result.RowsAffected()
	if n==0{return sql.ErrNoRows}
	return nil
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
	if strings.ContainsAny(p.Host,"\\r\\n\\t /") { return "",errors.New("proxy host contains invalid characters") }
	p.Protocol=strings.ToLower(p.Protocol)
	if p.Protocol!="socks5"&&p.Protocol!="http"&&p.Protocol!="https"{return "",upstream.ErrUnsupportedScheme}
	if p.Weight<0||p.Weight>1000000{return "",errors.New("proxy weight is outside allowed range")}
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
	var groupEnabled int
	if err:=s.db.QueryRowContext(ctx,"SELECT enabled FROM groups WHERE id=?",p.GroupID).Scan(&groupEnabled);err!=nil{return "",err}
	if groupEnabled!=1{return "",errors.New("cannot add upstream to a disabled group")}
	id,err:=newID();if err!=nil{return "",err}
	now:=time.Now().UTC().Format(time.RFC3339Nano)
	tx,err:=s.db.BeginTx(ctx,nil)
	if err!=nil{return "",err}
	defer tx.Rollback()
	_,err=tx.ExecContext(ctx,"INSERT INTO upstream_proxies(id,group_id,protocol,host,port,auth_username,auth_password_ciphertext,enabled,weight,tags_json,provider,region,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		id,p.GroupID,p.Protocol,p.Host,int(p.Port),p.Username,encrypted,boolInt(p.Enabled),p.Weight,p.TagsJSON,p.Provider,p.Region,p.Notes,now,now)
	if err!=nil{return "",fmt.Errorf("create upstream proxy: %w",err)}
	if _,err=tx.ExecContext(ctx,"INSERT INTO proxy_health(proxy_id,state) VALUES(?, 'unknown')",id);err!=nil{return "",err}
	if err=tx.Commit();err!=nil{return "",err}
	return id,nil
}

// ListGroupProxies implements rotation.CandidateSource and rechecks group ownership.
func (s *Store) ListGroupProxies(ctx context.Context,groupID string,window time.Duration)([]upstream.Proxy,error) {
	if groupID==""{return nil,errors.New("group ID is required")}
	if window<=0{window=15*time.Minute}
	cutoff:=time.Now().Add(-window).UTC().Format(time.RFC3339Nano)
	rows,err:=s.db.QueryContext(ctx,"SELECT p.id,p.group_id,p.protocol,p.host,p.port,p.auth_username,p.auth_password_ciphertext,p.enabled,p.weight,COALESCE(h.state,'unknown'),(SELECT COUNT(*) FROM proxy_selection_events e WHERE e.group_id=p.group_id AND e.proxy_id=p.id AND e.selected_at>=?) FROM upstream_proxies p JOIN groups g ON g.id=p.group_id LEFT JOIN proxy_health h ON h.proxy_id=p.id WHERE p.group_id=? AND g.enabled=1 ORDER BY p.id",cutoff,groupID)
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]upstream.Proxy,0)
	for rows.Next(){
		var p upstream.Proxy
		var port,enabled,weight int
		var encrypted []byte
		var healthState string
		var selections int64
		if err:=rows.Scan(&p.ID,&p.GroupID,&p.Protocol,&p.Host,&port,&p.Username,&encrypted,&enabled,&weight,&healthState,&selections);err!=nil{return nil,err}
		p.Port=uint16(port)
		p.Enabled=enabled==1
		p.Weight=weight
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
	_,err:=s.db.ExecContext(ctx,"INSERT INTO proxy_selection_events(group_id,proxy_id,selected_at,result,failure_category) VALUES(?,?,?,?,?)",groupID,proxyID,time.Now().UTC().Format(time.RFC3339Nano),result,failureCategory)
	return err
}

func boolInt(value bool)int{if value{return 1};return 0}

func ParseProxyRecord(raw,groupID string)(ProxyRecord,error){
	p,err:=upstream.ParseProxyURL(raw);if err!=nil{return ProxyRecord{},err}
	return ProxyRecord{GroupID:groupID,Protocol:p.Protocol,Host:p.Host,Port:p.Port,Username:p.Username,Password:p.Password,Enabled:true,Weight:1},nil
}
