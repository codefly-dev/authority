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

// heldStream is the hop's stream to a module, with the order of its two
// halves fixed: the request is sent only once the module has answered and
// its answer has reached the hop, and the answer is read only after that
// send returned.
type heldStream struct {
	grpc.ClientStream
	answered <-chan struct{}
	sent     chan struct{}
	once     *sync.Once
}

func (s heldStream) SendMsg(m any) error {
	<-s.answered
	// The module's handler returned; its status crosses to the hop's side
	// of the connection.
	time.Sleep(100 * time.Millisecond)
	err := s.ClientStream.SendMsg(m)
	s.once.Do(func() { close(s.sent) })
	return err
}

func (s heldStream) RecvMsg(m any) error {
	<-s.sent
	// The send's result is the first thing the hop learns.
	time.Sleep(100 * time.Millisecond)
	return s.ClientStream.RecvMsg(m)
}

// A module that answers before the hop has relayed the request to it is
// still the one whose status the caller is told. gRPC then ends the hop's
// send with io.EOF, which says only that the stream is over and that its
// status is read from the stream; the hop told the caller Internal, "could
// not forward the call", whenever that send lost the race with the module's
// answer, and the module's own PermissionDenied or Unavailable was gone.
func TestAModuleThatAnswersBeforeItIsSentTheRequestIsStillTheOneThatAnswers(t *testing.T) {
	for _, code := range []codes.Code{codes.Unavailable, codes.PermissionDenied} {
		t.Run(code.String(), func(t *testing.T) {
			answered := make(chan struct{})
			listener := bufconn.Listen(1 << 20)
			module := grpc.NewServer(grpc.UnknownServiceHandler(func(any, grpc.ServerStream) error {
				defer close(answered)
				return status.Error(code, "the module's own reason")
			}))
			go func() { _ = module.Serve(listener) }()
			t.Cleanup(module.Stop)
			var sendEnded error
			held := grpc.WithStreamInterceptor(func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
				stream, err := streamer(ctx, desc, cc, method, opts...)
				if err != nil {
					return nil, err
				}
				return recordingSend{heldStream{ClientStream: stream, answered: answered, sent: make(chan struct{}), once: &sync.Once{}}, &sendEnded}, nil
			})
			through, refused := throughHop(t, dial(t, listener, held, grpc.WithDefaultCallOptions(forward.CallOptions()...)))

			err := through.Invoke(withContext(), readProcedure, &emptypb.Empty{}, &emptypb.Empty{})
			if !errors.Is(sendEnded, io.EOF) {
				t.Fatalf("the hop's send to a module that had answered ended with %v, not io.EOF: the case would prove nothing", sendEnded)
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

// recordingSend keeps how the hop's send to the module ended.
type recordingSend struct {
	heldStream
	ended *error
}

func (s recordingSend) SendMsg(m any) error {
	err := s.heldStream.SendMsg(m)
	*s.ended = err
	return err
}
