import NatsCodeCert.Spec.AuthCallout

namespace NatsCodeCert.BugInjection.Historical.N09

open NatsCodeCert.Spec.AuthCallout

/-- Concrete multi-hunk witnesses for N09 (`GHSA-7mrx-vpq7-fhmp`, commits `e1b5b7e92b74`, `48bce1a09d17`, `9e7caa3889fe`):
    1) Non-service user in an external-auth account (`stN09a`),
    2) Programmatic `opts.AuthCallout.Account == ""` client on `$G` (`stN09b`),
    3) Post-auth client undergoing `updateDefaultPermissions` refresh (`stN09c`). -/
def stN09a : AuthClientState :=
  { configuredAccountEmpty := false
    accountIsGlobal := false
    externalAuthActive := true
    isAuthServiceUser := false
    pubDeniedReqAuth := false
    subDeniedReqAuth := false
    pubDeniedReplyInbox := false
    subDeniedReplyInbox := false }

def stN09b : AuthClientState :=
  { configuredAccountEmpty := true
    accountIsGlobal := true
    externalAuthActive := false
    isAuthServiceUser := false
    pubDeniedReqAuth := false
    subDeniedReqAuth := false
    pubDeniedReplyInbox := false
    subDeniedReplyInbox := false }

def stN09c : AuthClientState :=
  applyDenyAuthCalloutSubjects stN09a

end NatsCodeCert.BugInjection.Historical.N09
