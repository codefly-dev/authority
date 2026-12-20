// Package forwardtest holds shared test cases for HTTP and gRPC forwarding.
package forwardtest

// UntrustedIdentityHeaders covers both transports independently of the production strip list.
var UntrustedIdentityHeaders = []string{
	"x-forwarded-client-cert", "x-codefly-workload-presenter",
	"x-codefly-internal-token", "x-codefly-gateway-token",
	"grpc-metadata-x-forwarded-client-cert", "grpc-metadata-authorization",
	"grpc-metadata-x-codefly-hop-owner", "grpc-metadata-x-codefly-work-context",
	"grpc-metadata-x-codefly-workload-presenter", "grpc-metadata-x-codefly-internal-token",
	"grpc-metadata-x-codefly-gateway-token", "grpc-metadata-cookie", "grpc-metadata-proxy-authorization",
}
