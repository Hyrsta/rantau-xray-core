package outbound

import (
	"context"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
)

// The Rantau engine watches whether anything answers behind this outbound's server, so a server that takes every
// connection and has no internet of its own is checked at once instead of at the next periodic check.
var answerObserver atomic.Pointer[func(context.Context, bool)]

// SetAnswerObserver sets one process-wide function told what became of each connection to a site: true when the first of
// its answer came, false when the server ended the connection before that although the program still waited (it sends its
// response header together with the first of the answer). Nothing is said when the program closed first, for a flow of UDP
// that nothing answered, which is common, or for a dial that failed (SetDialObserver). nil removes the function. It must return quickly.
func SetAnswerObserver(observe func(ctx context.Context, answered bool)) {
	if observe == nil {
		answerObserver.Store(nil)
		return
	}
	answerObserver.Store(&observe)
}

// answerWatch is one request's.
type answerWatch struct {
	ctx  context.Context
	udp  bool
	left atomic.Bool // the program has sent its last, or is gone
}

func (w *answerWatch) programLeft() { w.left.Store(true) }

// header takes the outcome of reading the server's response header.
func (w *answerWatch) header(err error) {
	observe := answerObserver.Load()
	if observe == nil || err != nil && (w.udp || w.left.Load() || w.ctx.Err() != nil) {
		return
	}
	(*observe)(w.ctx, err == nil)
}

func watchAnswer(ctx context.Context, target net.Destination) *answerWatch {
	return &answerWatch{ctx: ctx, udp: target.Network == net.Network_UDP}
}
