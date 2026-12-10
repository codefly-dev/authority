package forward_test

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/hop/go"
	"github.com/codefly-dev/authority/libraries/hop/go/decide"
	"github.com/codefly-dev/authority/libraries/hop/go/forward"
	"github.com/codefly-dev/authority/libraries/hop/go/hoptest"
	"github.com/codefly-dev/authority/libraries/hop/go/routing"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const readProcedure = "/example.v1.Service/Read"

// withContext is a call carrying a Work Context, which the hop's stamp signs over.
func withContext() context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), hop.WorkContextKey, "wc-model")
}

// throughHop is a gRPC face in front of upstream, deciding every call for the
// module, and the log of what it refused.
func throughHop(t *testing.T, upstream *grpc.ClientConn) (grpc.ClientConnInterface, *[]string) {
	t.Helper()
	refused := &[]string{}
	p := &forward.Proxy{
		Decide: func(context.Context, string, metadata.MD) (decide.Decision, error) {
			return decide.Decision{Module: "model", Route: &routing.RouteEndpoint{Address: "model", Transport: "grpc"},
				Identity: hop.Identity{Expires: time.Now().Add(time.Minute).Unix(), Owner: "jane", OwnerKind: "human", Tenant: "acme"}}, nil
		},
		Upstreams: map[string]*grpc.ClientConn{"model": upstream},
		Signer:    hoptest.Signer(proof), Ready: published(t, hoptest.Signer(proof)),
		Refused: func(method string, err error) { *refused = append(*refused, method+": "+err.Error()) },
	}
	return serve(t, p.ServerOptions(), func(*grpc.Server) {}), refused
}

// A module that cannot be dialled did not answer: the caller is told so,
// Unavailable, and not the transport error, which names the module's internal
// address. The hop's log is told that.
func TestAModuleThatCannotBeDialledIsUnavailableAndItsAddressStaysInTheLog(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := closed.Addr().String()
	_ = closed.Close()
	upstream, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(forward.CallOptions()...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upstream.Close() })
	through, refused := throughHop(t, upstream)

	err = through.Invoke(withContext(), readProcedure, &emptypb.Empty{}, &emptypb.Empty{})
	if status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "the module did not answer" {
		t.Fatalf("the caller was told %v", err)
	}
	if len(*refused) != 1 || !strings.Contains((*refused)[0], address) {
		t.Fatalf("the hop's log was told %v", *refused)
	}
}

// A module's own status reaches the caller as it is: code and message,
// Unavailable included. Only a module that never answered is reworded.
func TestAModulesOwnStatusReachesTheCallerAsIs(t *testing.T) {
	for _, code := range []codes.Code{codes.Unavailable, codes.FailedPrecondition, codes.PermissionDenied} {
		t.Run(code.String(), func(t *testing.T) {
			listener := bufconn.Listen(1 << 20)
			module := grpc.NewServer(grpc.UnknownServiceHandler(func(any, grpc.ServerStream) error {
				return status.Error(code, "the module's own reason")
			}))
			go func() { _ = module.Serve(listener) }()
			t.Cleanup(module.Stop)
			through, refused := throughHop(t, dial(t, listener, grpc.WithDefaultCallOptions(forward.CallOptions()...)))

			err := through.Invoke(withContext(), readProcedure, &emptypb.Empty{}, &emptypb.Empty{})
			if status.Code(err) != code || status.Convert(err).Message() != "the module's own reason" {
				t.Fatalf("the caller was told %v, want %v the module's own reason", err, code)
			}
			if len(*refused) != 0 {
				t.Fatalf("a module's answer is not a refusal of the hop's: %v", *refused)
			}
		})
	}
}

// heldStream is the hop's stream to a module with the order of its two
// halves fixed, by what happened and not by waiting a while: the module's
// whole answer is read off the stream first, so the stream has ended; only
// then is the hop's request sent on it (and, where until is set, only once
// until is closed); and the answer is handed to the hop only after that send
// returned.
type heldStream struct {
	grpc.ClientStream
	until   <-chan struct{}
	read    sync.Once
	ended   chan struct{}
	answer  []given
	sending sync.Once
	sent    chan struct{}
	// sendEnded is told how the hop's send ended.
	sendEnded chan error
}

// given is one thing the module's stream gave: a message, or its end.
type given struct {
	frame *forward.Frame
	err   error
}

func hold(stream grpc.ClientStream, until <-chan struct{}) *heldStream {
	return &heldStream{ClientStream: stream, until: until, ended: make(chan struct{}), sent: make(chan struct{}), sendEnded: make(chan error, 1)}
}

func (s *heldStream) SendMsg(m any) error {
	<-s.ended
	if s.until != nil {
		<-s.until
	}
	err := s.ClientStream.SendMsg(m)
	s.sending.Do(func() {
		s.sendEnded <- err
		close(s.sent)
	})
	return err
}

func (s *heldStream) RecvMsg(m any) error {
	s.read.Do(func() {
		for {
			f := &forward.Frame{}
			err := s.ClientStream.RecvMsg(f)
			s.answer = append(s.answer, given{f, err})
			if err != nil {
				break
			}
		}
		close(s.ended)
	})
	<-s.sent
	next := s.answer[0]
	s.answer = s.answer[1:]
	if next.err != nil {
		return next.err
	}
	*m.(*forward.Frame) = *next.frame
	return nil
}

// answersEarly is a module that answers before reading the request, behind
// a hop whose grant expires at expires, the hop's stream to it held in the
// order heldStream fixes. until, when it answers a channel, holds the hop's
// send further.
func answersEarly(t *testing.T, expires time.Time, until func(ctx context.Context) <-chan struct{}, answer func(grpc.ServerStream) error) (grpc.ClientConnInterface, *[]string, func() error) {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	module := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error { return answer(stream) }))
	go func() { _ = module.Serve(listener) }()
	t.Cleanup(module.Stop)
	streams := make(chan *heldStream, 1)
	held := grpc.WithStreamInterceptor(func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		stream, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil {
			return nil, err
		}
		h := hold(stream, until(ctx))
		streams <- h
		return h, nil
	})
	refused := &[]string{}
	p := &forward.Proxy{
		Decide: func(context.Context, string, metadata.MD) (decide.Decision, error) {
			return decide.Decision{Module: "model", Route: &routing.RouteEndpoint{Address: "model", Transport: "grpc"},
				Identity: hop.Identity{Expires: expires.Unix(), Owner: "jane", OwnerKind: "human", Tenant: "acme"}}, nil
		},
		Upstreams: map[string]*grpc.ClientConn{"model": dial(t, listener, held, grpc.WithDefaultCallOptions(forward.CallOptions()...))},
		Signer:    hoptest.Signer(proof), Ready: published(t, hoptest.Signer(proof)),
		Refused: func(method string, err error) { *refused = append(*refused, method+": "+err.Error()) },
	}
	return serve(t, p.ServerOptions(), func(*grpc.Server) {}), refused, func() error {
		// A hop that never opens the stream, or never sends on it, fails
		// the case; it does not hang it.
		select {
		case stream := <-streams:
			select {
			case err := <-stream.sendEnded:
				return err
			case <-time.After(caseDeadline):
			}
		case <-time.After(caseDeadline):
		}
		t.Fatalf("the hop sent nothing to the module within %s", caseDeadline)
		return nil
	}
}

// caseDeadline is how long a case of this file waits for the hop before it
// fails: long for a slow runner, and short of forever.
const caseDeadline = 30 * time.Second

// calling is withContext under the case's deadline: a hop that never
// answers fails the call, and the case with it.
func calling(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(withContext(), caseDeadline)
	t.Cleanup(cancel)
	return ctx
}

func unheld(context.Context) <-chan struct{} { return nil }

// A module that answers before the hop has relayed the request to it is
// still the one whose status the caller is told. gRPC then ends the hop's
// send with io.EOF, which says only that the stream is over and that its
// status is read from the stream; the hop told the caller Internal, "could
// not forward the call", whenever that send lost the race with the module's
// answer, and the module's own PermissionDenied or Unavailable was gone.
func TestAModuleThatAnswersBeforeItIsSentTheRequestIsStillTheOneThatAnswers(t *testing.T) {
	for _, code := range []codes.Code{codes.Unavailable, codes.PermissionDenied} {
		t.Run(code.String(), func(t *testing.T) {
			through, refused, sendEnded := answersEarly(t, time.Now().Add(time.Minute), unheld, func(grpc.ServerStream) error {
				return status.Error(code, "the module's own reason")
			})
			err := through.Invoke(calling(t), readProcedure, &emptypb.Empty{}, &emptypb.Empty{})
			if ended := sendEnded(); !errors.Is(ended, io.EOF) {
				t.Fatalf("the hop's send to a module that had answered ended with %v, not io.EOF: the case would prove nothing", ended)
			}
			if status.Code(err) != code || status.Convert(err).Message() != "the module's own reason" {
				t.Fatalf("the caller was told %v, want %v the module's own reason", err, code)
			}
			if len(*refused) != 0 {
				t.Fatalf("a module's answer is not a refusal of the hop's: %v", *refused)
			}
		})
	}
}

// A module that answers the call, reply and OK, before reading the request:
// the caller has its reply. The hop's send ends with io.EOF there too, and
// the reply was lost to the same Internal.
func TestAModuleThatRepliesBeforeItIsSentTheRequestHasItsReplyDelivered(t *testing.T) {
	through, refused, sendEnded := answersEarly(t, time.Now().Add(time.Minute), unheld, func(stream grpc.ServerStream) error {
		if err := stream.SetHeader(metadata.Pairs("x-module", "answered")); err != nil {
			return err
		}
		return stream.SendMsg(&wrapperspb.StringValue{Value: "the module's reply"})
	})
	var reply wrapperspb.StringValue
	var header metadata.MD
	err := through.Invoke(calling(t), readProcedure, &emptypb.Empty{}, &reply, grpc.Header(&header))
	if ended := sendEnded(); !errors.Is(ended, io.EOF) {
		t.Fatalf("the hop's send to a module that had answered ended with %v, not io.EOF: the case would prove nothing", ended)
	}
	if err != nil || reply.GetValue() != "the module's reply" {
		t.Fatalf("the caller was told %v and given %q, want the module's reply", err, reply.GetValue())
	}
	if got := header.Get("x-module"); len(got) != 1 || got[0] != "answered" {
		t.Fatalf("the module's header reached the caller as %v", header)
	}
	if len(*refused) != 0 {
		t.Fatalf("a module's answer is not a refusal of the hop's: %v", *refused)
	}
}

// The same early answer, and the grant the call was admitted under expires
// before the hop's send returns: the caller is told the expiry, as for any
// call still open at it, and not the module's status nor a failure of the
// hop's. The send is held until the forwarded call's own deadline, which is
// the grant's expiry.
//
// The proxy decides expiry in one place, for every way a call ends; with
// that decision taken out, this case is told the module's PermissionDenied
// and fails. It does not hold the fix above (it passes without it, where
// the expiry was decided before the ended send was looked at): it holds
// that the fix did not put the module's answer ahead of the expiry.
func TestAnEarlyAnswerOnACallThatOutlivesItsGrantIsReportedAsTheExpiry(t *testing.T) {
	// Expiry is carried in whole seconds: the next one but one.
	expires := time.Unix(time.Now().Add(2*time.Second).Unix(), 0)
	through, _, sendEnded := answersEarly(t, expires, func(ctx context.Context) <-chan struct{} { return ctx.Done() }, func(grpc.ServerStream) error {
		return status.Error(codes.PermissionDenied, "the module's own reason")
	})
	err := through.Invoke(calling(t), readProcedure, &emptypb.Empty{}, &emptypb.Empty{})
	if ended := sendEnded(); ended == nil {
		t.Fatal("the hop's send to a module that had answered, on a call past its expiry, was taken: the case would prove nothing")
	}
	if time.Now().Before(expires) {
		t.Fatal("the call ended before its grant expired: the case would prove nothing")
	}
	if want := hop.ExpiredStatus(); status.Code(err) != status.Code(want) || status.Convert(err).Message() != status.Convert(want).Message() {
		t.Fatalf("the caller was told %v, want %v", err, want)
	}
}

// brokenSend is the hop's stream to a module on which nothing can be sent:
// the send fails with broken, which is not the end of the stream.
type brokenSend struct {
	grpc.ClientStream
	broken error
	tried  chan struct{}
	once   *sync.Once
}

func (s brokenSend) SendMsg(any) error {
	s.once.Do(func() { close(s.tried) })
	return s.broken
}

// A send that fails for any other reason than the stream having ended is
// the hop's failure, and the caller is told so, Internal: no module answered
// anything. Only io.EOF means "the module ended the stream, read its
// status"; a hop that took every failed send for that would wait on a module
// it never reached and report whatever the stream said last.
func TestASendThatFailsWithTheStreamStillOpenIsTheHopsOwnFailure(t *testing.T) {
	listener := bufconn.Listen(1 << 20)
	// The module waits for a request that never comes.
	module := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		<-stream.Context().Done()
		return status.Error(codes.Aborted, "the module's own reason, which nobody should be told")
	}))
	go func() { _ = module.Serve(listener) }()
	t.Cleanup(module.Stop)
	tried := make(chan struct{})
	broken := grpc.WithStreamInterceptor(func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		stream, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil {
			return nil, err
		}
		return brokenSend{ClientStream: stream, broken: errors.New("the connection to the module broke"), tried: tried, once: &sync.Once{}}, nil
	})
	through, _ := throughHop(t, dial(t, listener, broken, grpc.WithDefaultCallOptions(forward.CallOptions()...)))

	err := through.Invoke(calling(t), readProcedure, &emptypb.Empty{}, &emptypb.Empty{})
	select {
	case <-tried:
	default:
		t.Fatal("the hop never tried to send: the case would prove nothing")
	}
	if status.Code(err) != codes.Internal || !strings.Contains(status.Convert(err).Message(), "the hop could not forward the call to the module") ||
		strings.Contains(status.Convert(err).Message(), "the module's own reason") {
		t.Fatalf("the caller was told %v, want the hop's own Internal failure to forward", err)
	}
}
