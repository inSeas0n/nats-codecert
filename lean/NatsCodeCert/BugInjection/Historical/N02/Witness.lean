import NatsCodeCert.Spec.OcspListener

namespace NatsCodeCert.BugInjection.Historical.N02

open NatsCodeCert.Spec.OcspListener

/-- Concrete witness for N02 (`GHSA-q57r-qh7g-9wgm`, commit `ccd898ea86ac`):
    Standard TLS listener has `verify_and_map`, user `uid = 7` has empty password (`hasPassword = false`),
    attacker connects on non-mapping listener (`connTlsMap = false`) with empty password. -/
def optsN02 : ListenerOptions :=
  { tlsMap := true
    dontListen := false
    wsTlsMap := false
    wsPortActive := true
    wsTlsConfig := false
    wsRequestClientCert := false
    mqttTlsMap := false
    mqttPortActive := false
    leafTlsMap := false
    leafPortActive := false
    leafHasOwnCreds := false
    noAuthUser := none }

def userN02 : UserRecord :=
  { uid := 7
    hasPassword := false
    passwordHash := 0
    proxyRequired := false
    allowedConnTypes := [] }

end NatsCodeCert.BugInjection.Historical.N02
