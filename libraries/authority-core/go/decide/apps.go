package decide

import (
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// AppGrant is a host's additional limit on a team's use of one app. An
// organisation installs a solution once. These declarations identify that
// target and never confer an installation role, a binding or a module scope.
type AppGrant struct {
	Organization string `json:"organization"`
	Solution     string `json:"solution"`
	App          string `json:"app"`
	Team         string `json:"team"`
	Role         string `json:"role"`
}

// AppRoles keeps operating the app separate from administering it.
type AppRoles struct {
	User, Admin bool
}

// HeldAppRoles uses live session membership, never the teams recorded on a
// past capability. Hosts must also check the active installation and issue
// through its approved bindings. Casts and role views cannot express an app
// restriction yet, so neither can exercise a team's app grants.
func HeldAppRoles(person domain.Person, solution, app string, grants []AppGrant) AppRoles {
	var roles AppRoles
	if person.ID == "" || person.Organization == "" || person.Cast != "" || len(person.View) != 0 || solution == "" || app == "" {
		return roles
	}
	for _, g := range grants {
		if g.Organization != person.Organization || g.Solution != solution || g.App != app ||
			g.Team == "" || !slices.Contains(person.Teams, g.Team) {
			continue
		}
		switch g.Role {
		case domain.UserRole:
			roles.User = true
		case domain.AdminRole:
			roles.Admin = true
		}
	}
	return roles
}
