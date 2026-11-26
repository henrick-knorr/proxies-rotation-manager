package health

import (
	"context"
	"errors"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

type Persistence interface {
	SaveHealthSnapshot(ctx context.Context, snapshot Snapshot) error
	RecordSelection(ctx context.Context, groupID, proxyID, result, failureCategory string) error
}

type Observer struct {
	Monitor *Monitor
	Persistence Persistence
	Now func() time.Time
}

func (o *Observer) clock() time.Time {
	if o.Now!=nil{return o.Now()}
	return time.Now()
}

func (o *Observer) UpstreamAttemptFailed(ctx context.Context,groupID,proxyID string,attemptErr error) {
	if o==nil||o.Monitor==nil{return}
	category:="upstream_connect"
	if errors.Is(attemptErr,upstream.ErrProxyAuth){category="upstream_authentication"}
	snapshot:=o.Monitor.ReportFailure(groupID,proxyID,category,"upstream connection establishment failed",o.clock())
	if o.Persistence!=nil {
		persistCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
		defer cancel()
		_ = o.Persistence.SaveHealthSnapshot(persistCtx,snapshot)
		_ = o.Persistence.RecordSelection(persistCtx,groupID,proxyID,"failed",category)
	}
}

func (o *Observer) UpstreamAttemptSucceeded(ctx context.Context,groupID,proxyID string) {
	if o==nil||o.Monitor==nil{return}
	snapshot:=o.Monitor.ReportSuccess(groupID,proxyID,o.clock())
	if o.Persistence!=nil {
		persistCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
		defer cancel()
		_ = o.Persistence.SaveHealthSnapshot(persistCtx,snapshot)
		_ = o.Persistence.RecordSelection(persistCtx,groupID,proxyID,"connected","")
	}
}
