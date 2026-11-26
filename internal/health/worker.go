package health

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

type GroupConfig struct {
	ID string
	Enabled bool
	LeastUsedWindow time.Duration
	HealthInterval time.Duration
	HealthTimeout time.Duration
	FailureThreshold int
	RecoveryCooldown time.Duration
	RecoverySuccesses int
}

type GroupSource interface {
	ListHealthGroups(ctx context.Context) ([]GroupConfig,error)
}

type HealthLoader interface {
	LoadGroupHealth(ctx context.Context,groupID string)([]Snapshot,error)
}

type Worker struct {
	Groups GroupSource
	Proxies interface {
		ListGroupProxies(ctx context.Context,groupID string,window time.Duration)([]upstream.Proxy,error)
	}
	Prober interface {
		ProbeEndpoint(ctx context.Context,proxy upstream.Proxy) upstream.ProbeResult
		ProbeEgress(ctx context.Context,proxy upstream.Proxy,target string) upstream.ProbeResult
	}
	Monitor *Monitor
	Persistence interface {
		SaveHealthSnapshot(ctx context.Context,snapshot Snapshot) error
	}
	Target string
	Concurrency int
	ScanInterval time.Duration
}

func (w *Worker) Run(ctx context.Context) error {
	if w==nil||w.Groups==nil||w.Proxies==nil||w.Prober==nil||w.Monitor==nil {
		return errors.New("health worker dependencies are incomplete")
	}
	if w.Target=="" { return errors.New("explicit health egress target is required") }
	interval:=w.ScanInterval
	if interval<=0{interval=5*time.Second}
	concurrency:=w.Concurrency
	if concurrency<=0{concurrency=8}
	ticker:=time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err:=w.scan(ctx,concurrency);err!=nil&&ctx.Err()==nil{return err}
		select{
		case <-ctx.Done():return nil
		case <-ticker.C:
		}
	}
}

func (w *Worker) scan(ctx context.Context,concurrency int)error {
	groups,err:=w.Groups.ListHealthGroups(ctx)
	if err!=nil{return err}
	sem:=make(chan struct{},concurrency)
	var wg sync.WaitGroup
	for _,group:=range groups {
		if !group.Enabled{continue}
		if err:=w.Monitor.ConfigureGroup(group.ID,Config{
			CheckInterval:group.HealthInterval,FailureThreshold:group.FailureThreshold,
			RecoveryCooldown:group.RecoveryCooldown,RecoverySuccesses:group.RecoverySuccesses,
		});err!=nil{return err}
		if loader,ok:=w.Persistence.(HealthLoader);ok {
			snapshots,loadErr:=loader.LoadGroupHealth(ctx,group.ID)
			if loadErr!=nil{return loadErr}
			for _,snapshot:=range snapshots { if err:=w.Monitor.Restore(snapshot);err!=nil{return err} }
		}
		proxies,err:=w.Proxies.ListGroupProxies(ctx,group.ID,group.LeastUsedWindow)
		if err!=nil{return err}
		for _,proxy:=range proxies {
			if !proxy.Enabled{continue}
			now:=time.Now()
			if !w.Monitor.BeginProbe(group.ID,proxy.ID,now){continue}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				w.Monitor.CancelProbe(group.ID, proxy.ID)
				continue
			}
			wg.Add(1)
			go func(g GroupConfig,p upstream.Proxy){
				defer wg.Done()
				defer func(){<-sem}()
				jitter:=time.Duration(rand.Int63n(int64(1500*time.Millisecond)))
				timer:=time.NewTimer(jitter)
				select {
				case <-ctx.Done():
					timer.Stop()
					w.Monitor.CancelProbe(g.ID, p.ID)
					return
				case <-timer.C:
				}
				probeCtx,cancel:=context.WithTimeout(ctx,g.HealthTimeout)
				defer cancel()
				endpoint:=w.Prober.ProbeEndpoint(probeCtx,p)
				if !endpoint.Reachable {
					snapshot:=w.Monitor.ReportFailure(g.ID,p.ID,"proxy_connect","upstream endpoint is unreachable",time.Now())
					w.persist(snapshot)
					return
				}
				egress:=w.Prober.ProbeEgress(probeCtx,p,w.Target)
				if !egress.Egress {
					category:=egress.FailureCategory
					if category==""{category="egress_failed"}
					snapshot:=w.Monitor.ReportFailure(g.ID,p.ID,category,"upstream protocol negotiation or egress check failed",time.Now())
					w.persist(snapshot)
					return
				}
				snapshot:=w.Monitor.ReportSuccess(g.ID,p.ID,time.Now())
				w.persist(snapshot)
			}(group,proxy)
		}
	}
	wg.Wait()
	return ctx.Err()
}

func (w *Worker) persist(snapshot Snapshot) {
	if w.Persistence==nil{return}
	persistCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
	defer cancel()
	_ = w.Persistence.SaveHealthSnapshot(persistCtx,snapshot)
}
