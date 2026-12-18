package domain

import "github.com/codefly-dev/authority/libraries/solutionhost/go"

// AppPolicy is the reviewed projection and team grants of one installation.
// Revision is the compare-and-swap version for the whole policy. Generation
// and Digest identify the signed delivery the administrator reviewed.
type AppPolicy struct {
	Organization   string                     `json:"organization"`
	InstallationID string                     `json:"installationId"`
	Target         string                     `json:"target"`
	Digest         string                     `json:"digest"`
	Generation     uint64                     `json:"generation"`
	Revision       uint64                     `json:"revision"`
	Apps           []solutionhost.SolutionApp `json:"apps"`
	Grants         []AppGrant                 `json:"grants"`
	Suspended      []string                   `json:"suspended"`
}

// AppGrant exists only under its policy. It cannot confer installation roles.
type AppGrant struct {
	App  string `json:"app"`
	Team string `json:"team"`
	Role string `json:"role"`
}
