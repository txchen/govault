package api

import "errors"

type LoginStage string

const (
	ResponseStage LoginStage = "token response"
	MetadataStage LoginStage = "password unlock information"
	UnwrapStage   LoginStage = "account key"
	AccountStage  LoginStage = "account security verification"
	IdentityStage LoginStage = "account identity"
	SyncStage     LoginStage = "vault sync"
	DecryptStage  LoginStage = "vault decryption"
	PersistStage  LoginStage = "saving sign-in"
)

// PostTokenError means the identity service accepted the grant. A factor
// may have been consumed, even when the response itself couldn't be read.
type PostTokenError struct {
	Stage LoginStage
	Err   error
}

func (e *PostTokenError) Error() string { return "sign-in accepted; failed during " + string(e.Stage) }
func (e *PostTokenError) Unwrap() error { return e.Err }
func AfterToken(stage LoginStage, err error) error {
	var accepted *PostTokenError
	if err == nil || errors.As(err, &accepted) {
		return err
	}
	return &PostTokenError{stage, err}
}
func Accepted(err error) bool { var p *PostTokenError; return errors.As(err, &p) }
