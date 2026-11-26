package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/api"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/auth"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/health"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/limits"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/rotation"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/socks5"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/storage"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

func main() {
	if len(os.Args)>1 && os.Args[1]=="healthcheck" {
		if err:=healthcheck();err!=nil{os.Exit(1)}
		return
	}
	if err:=run();err!=nil {
		slog.Error("service stopped", "error",err)
		os.Exit(1)
	}
}

func run() error {
	databasePath:=env("DATABASE_PATH","/data/proxies.db")
	if databasePath!=":memory:" {
		if err:=os.MkdirAll(filepath.Dir(databasePath),0700);err!=nil{return fmt.Errorf("create data directory: %w",err)}
	}
	adminToken:=os.Getenv("ADMIN_API_TOKEN")
	if len(adminToken)<32{return errors.New("ADMIN_API_TOKEN is required and must contain at least 32 characters")}
	healthTarget:=strings.TrimSpace(os.Getenv("HEALTH_PROBE_TARGET"))
	if healthTarget==""{return errors.New("HEALTH_PROBE_TARGET is required; configure an explicit safe host:port for upstream egress checks")}
	healthHost,healthPortText,err:=net.SplitHostPort(healthTarget)
	if err!=nil||healthHost==""{return errors.New("HEALTH_PROBE_TARGET must be a valid host:port")}
	healthPort,portErr:=strconv.Atoi(healthPortText)
	if portErr!=nil||healthPort<1||healthPort>65535{return errors.New("HEALTH_PROBE_TARGET port must be between 1 and 65535")}

	key,err:=security.LoadEncryptionKey(os.Getenv("ENCRYPTION_KEY"),os.Getenv("ENCRYPTION_KEY_FILE"))
	if err!=nil{return err}
	secretBox,err:=security.NewSecretBox(key)
	clear(key)
	if err!=nil{return err}

	ctx,stop:=signal.NotifyContext(context.Background(),syscall.SIGINT,syscall.SIGTERM)

	store,err:=storage.Open(ctx,databasePath)
	if err!=nil{stop();return err}
	defer func(){stop();_ = store.Close()}()
	store.SetSecretBox(secretBox)
	if err:=store.ValidateSecrets(ctx);err!=nil{return fmt.Errorf("validate stored upstream secrets: %w",err)}

	monitor:=health.NewMonitor()
	selector:=rotation.NewSelector(store)
	limiter:=limits.NewGroupLimiter(envInt("MAX_ACTIVE_CONNECTIONS",10000))
	groups,err:=store.ListGroups(ctx)
	if err!=nil{return err}
	for _,group:=range groups {
		if err:=selector.SetPolicy(group.ID,rotation.Policy{
			Strategy:rotation.Strategy(group.RotationStrategy),
			StickyTTL:group.StickyTTL,
			LeastUsedWindow:group.LeastUsedWindow,
		});err!=nil{return fmt.Errorf("load policy for group %s: %w",group.ID,err)}
		if err:=monitor.ConfigureGroup(group.ID,health.Config{
			CheckInterval:group.HealthInterval,
			FailureThreshold:group.FailureThreshold,
			RecoveryCooldown:group.RecoveryCooldown,
			RecoverySuccesses:group.RecoverySuccesses,
		});err!=nil{return err}
		if err:=limiter.SetGroupLimit(group.ID,group.MaxConnections);err!=nil{return err}
		snapshots,err:=store.LoadGroupHealth(ctx,group.ID)
		if err!=nil{return err}
		for _,snapshot:=range snapshots {
			if err:=monitor.Restore(snapshot);err!=nil{return err}
		}
	}

	observer:=&health.Observer{Monitor:monitor,Persistence:store}
	outbound:=&upstream.Dialer{
		Selector:selector,
		ConnectTimeout:10*time.Second,
		MaxAttempts:3,
		Observer:observer,
		MetricsObserver:store,
		Tracker:selector,
		AttemptsForGroup:func(callCtx context.Context,groupID string)int{
			group,err:=store.GetGroup(callCtx,groupID);if err!=nil{return 3};return group.MaxAttempts
		},
		ConnectTimeoutForGroup:func(callCtx context.Context,groupID string)time.Duration{
			group,err:=store.GetGroup(callCtx,groupID);if err!=nil{return 10*time.Second};return group.ConnectTimeout
		},
	}

	healthWorker:=&health.Worker{
		Groups:store,Proxies:store,Prober:outbound,Monitor:monitor,
		Persistence:store,Target:healthTarget,Concurrency:envInt("HEALTH_PROBE_CONCURRENCY",8),
	}
	gateway:=&socks5.Server{
		Authenticator:&auth.Authenticator{Repository:auth.SQLiteCredentialRepository{Store:store}},
		Dialer:outbound,Limiter:limiter,
		AuthGuard:limits.NewAuthRateLimiter(envInt("AUTH_FAILURES_PER_MINUTE",10),time.Minute,envDuration("AUTH_BLOCK_DURATION",5*time.Minute)),
		HandshakeTimeout:10*time.Second,MaxConcurrentHandshakes:envInt("MAX_CONCURRENT_HANDSHAKES",256),
		RelayTimeout:envDuration("RELAY_IDLE_TIMEOUT",5*time.Minute),
	}
	socksAddress:=env("SOCKS5_LISTEN_ADDR",":1080")
	socksListener,err:=net.Listen("tcp",socksAddress)
	if err!=nil{return fmt.Errorf("listen for SOCKS5 on %s: %w",socksAddress,err)}

	apiServer,err:=api.NewServer(store,adminToken)
	if err!=nil{_ = socksListener.Close();return err}
	apiServer.SetProxyTester(outbound,healthTarget)
	apiServer.SetGatewayControl(gateway)
	apiServer.SetPolicyUpdatedHook(func(callCtx context.Context,groupID string)error{
		group,err:=store.GetGroup(callCtx,groupID)
		if err!=nil{return err}
		if err:=selector.SetPolicy(groupID,rotation.Policy{Strategy:rotation.Strategy(group.RotationStrategy),StickyTTL:group.StickyTTL,LeastUsedWindow:group.LeastUsedWindow});err!=nil{return err}
		if err:=monitor.ConfigureGroup(groupID,health.Config{CheckInterval:group.HealthInterval,FailureThreshold:group.FailureThreshold,RecoveryCooldown:group.RecoveryCooldown,RecoverySuccesses:group.RecoverySuccesses});err!=nil{return err}
		return limiter.SetGroupLimit(groupID,group.MaxConnections)
	})
	httpAddress:=env("HTTP_LISTEN_ADDR",":8080")
	httpServer:=&http.Server{
		Addr:httpAddress,Handler:apiServer.Handler(),
		ReadHeaderTimeout:5*time.Second,ReadTimeout:15*time.Second,
		WriteTimeout:30*time.Second,IdleTimeout:60*time.Second,
	}
	maintenanceDone:=make(chan struct{})
	go func(){
		defer close(maintenanceDone)
		ticker:=time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			pruneCtx,cancel:=context.WithTimeout(ctx,5*time.Second)
			if _,err:=store.PruneSelectionEvents(pruneCtx,envDuration("SELECTION_EVENT_RETENTION",30*24*time.Hour));err!=nil&&ctx.Err()==nil{slog.Warn("selection event retention cleanup failed","error",err)}
			if _,err:=store.PruneAuditEvents(pruneCtx,envDuration("AUDIT_EVENT_RETENTION",90*24*time.Hour));err!=nil&&ctx.Err()==nil{slog.Warn("audit event retention cleanup failed","error",err)}
			cancel()
			select {
			case <-ctx.Done():return
			case <-ticker.C:
			}
		}
	}()

	healthDone:=make(chan struct{})
	go func(){
		defer close(healthDone)
		if err:=healthWorker.Run(ctx);err!=nil&&ctx.Err()==nil{slog.Error("health worker stopped","error",err);stop()}
	}()

	errs:=make(chan error,2)
	gatewayDone:=make(chan struct{})
	httpDone:=make(chan struct{})
	go func(){defer close(gatewayDone);errs<-gateway.Serve(ctx,socksListener)}()
	go func(){
		defer close(httpDone)
		err:=httpServer.ListenAndServe()
		if errors.Is(err,http.ErrServerClosed){err=nil}
		errs<-err
	}()

	slog.Info("proxy rotation manager started","socks5",socksAddress,"http",httpAddress,"database",databasePath)
	select {
	case <-ctx.Done():
	case err:=<-errs:
		if err!=nil{slog.Error("listener stopped","error",err)}
		stop()
	}
	shutdownCtx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	_ = socksListener.Close()
	for _,done:=range []<-chan struct{}{gatewayDone,httpDone,healthDone,maintenanceDone} {
		select {
		case <-done:
		case <-shutdownCtx.Done():
			return errors.New("shutdown timed out waiting for background services")
		}
	}
	return nil
}


func healthcheck() error {
	address:=env("HTTP_LISTEN_ADDR",":8080")
	host,port,err:=net.SplitHostPort(address)
	if err!=nil{return fmt.Errorf("invalid HTTP_LISTEN_ADDR for healthcheck: %w",err)}
	if host==""||host=="0.0.0.0"||host=="::"{host="127.0.0.1"}
	target:="http://"+net.JoinHostPort(host,port)+"/healthz"
	client:=&http.Client{Timeout:2*time.Second}
	response,err:=client.Get(target)
	if err!=nil{return err}
	defer response.Body.Close()
	if response.StatusCode!=http.StatusOK{return fmt.Errorf("health endpoint returned %s",response.Status)}
	return nil
}

func env(key,fallback string)string {
	value:=strings.TrimSpace(os.Getenv(key))
	if value==""{return fallback}
	return value
}

func envInt(key string,fallback int)int {
	value:=strings.TrimSpace(os.Getenv(key))
	if value==""{return fallback}
	n,err:=strconv.Atoi(value)
	if err!=nil||n<0{return fallback}
	return n
}

func envDuration(key string,fallback time.Duration)time.Duration {
	value:=strings.TrimSpace(os.Getenv(key))
	if value==""{return fallback}
	d,err:=time.ParseDuration(value)
	if err!=nil||d<0{return fallback}
	return d
}
