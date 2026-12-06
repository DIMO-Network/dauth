package server

import (
	"context"
	"strings"
)

// An app is a did:dimo DID that publishes an app profile: the service
// #dimo_app, of type DimoApp, whose endpoint is the app's name. A person
// signs in to an app with a challenge whose audience is the app's DID (see
// Handlers.Challenge). These are did-directory's names for the profile; they
// are defined here, not imported, until did-directory exports them.
const (
	appServiceID   = "dimo_app"
	appServiceType = "DimoApp"
)

// appDIDPrefix is the only DID method an app audience may have.
const appDIDPrefix = "did:dimo:"

// isAppDID is the syntactic check on an audience entry that is not on the
// static list: it may be an app only if it is a valid did:dimo DID. The
// directory decides whether it is one.
func isAppDID(s string) bool {
	return strings.HasPrefix(s, appDIDPrefix) && isDID(s)
}

// IsApp reports whether did's current document has the service #dimo_app
// with type DimoApp and a non-empty endpoint. It checks only that the profile
// is there: the directory validates the whole profile when it is published,
// and the login when it reads it. Errors are the Directory's: ErrDIDNotFound,
// ErrDIDUnusable, or ErrDirectory when the directory did not answer.
func (v *Verifier) IsApp(ctx context.Context, did string) (bool, error) {
	services, err := v.Directory.Services(ctx, did)
	if err != nil {
		return false, err
	}
	for _, s := range services {
		if (s.ID == "#"+appServiceID || s.ID == did+"#"+appServiceID) && s.Type == appServiceType && s.Endpoint != "" {
			return true, nil
		}
	}
	return false, nil
}
