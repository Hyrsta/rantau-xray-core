package dns

import "context"

type questionObserverKey struct{}

// WithQuestionObserver makes the classic (UDP) resolvers of an instance built with this context call asked each time
// they send a question out: not for an answer from the cache, nor for one of the other kinds of resolver. An embedder
// whose UDP resolvers stand behind its proxy server learns from it that a request to the server follows. asked must
// return at once; it is given no name. Other users of this Xray copy keep normal behavior unless they opt in.
func WithQuestionObserver(ctx context.Context, asked func()) context.Context {
	return context.WithValue(ctx, questionObserverKey{}, asked)
}

func questionObserver(ctx context.Context) func() {
	asked, _ := ctx.Value(questionObserverKey{}).(func())
	return asked
}
