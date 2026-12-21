/-
  NatsCodeCert.Spec.OcspListener — Tier-2 Executable Model for Pillar I (N01–N03)
  Target: nats-io/nats-server v2.15.4 (server/ocsp.go, server/ocsp_peer.go, server/auth.go)
  Pure-Init Lean 4.37.0 (zero Mathlib, axiom ceiling <= {propext}).
-/

namespace NatsCodeCert.Spec.OcspListener

/-! ### N01 (GHSA-8xmc-886f-g496): MQTT OCSP Peer Config Scope (`server/ocsp.go:configureOCSP`) -/

inductive TlsListenerSlot where
  | client
  | websocket
  | mqtt
  | cluster
  deriving DecidableEq, Repr

structure TlsConfigOpts where
  ocspPeerEnabled : Bool
  ocspMode : Nat
  configId : Nat
  deriving DecidableEq, Repr

structure ServerTlsOpts where
  topLevelTlsConfig : Bool
  topLevelOpts : TlsConfigOpts
  wsTlsConfig : Bool
  wsOpts : TlsConfigOpts
  mqttTlsConfig : Bool
  mqttOpts : TlsConfigOpts
  clusterTlsConfig : Bool
  clusterOpts : TlsConfigOpts
  deriving DecidableEq, Repr

structure OcspBinding where
  slot : TlsListenerSlot
  opts : TlsConfigOpts
  deriving DecidableEq, Repr

/-- Exact v2.15.4 `configureOCSP` projection of per-listener TLS options. -/
def configureOCSP (sopts : ServerTlsOpts) : List OcspBinding :=
  let c0 : List OcspBinding :=
    if sopts.topLevelTlsConfig then [⟨.client, sopts.topLevelOpts⟩] else []
  let c1 : List OcspBinding :=
    if sopts.wsTlsConfig then c0 ++ [⟨.websocket, sopts.wsOpts⟩] else c0
  let c2 : List OcspBinding :=
    if sopts.mqttTlsConfig then c1 ++ [⟨.mqtt, sopts.mqttOpts⟩] else c1
  if sopts.clusterTlsConfig then c2 ++ [⟨.cluster, sopts.clusterOpts⟩] else c2

/-- Pre-fix N01 buggy `configureOCSP` (projected top-level `sopts.tlsConfigOpts` for MQTT). -/
def configureOCSP_buggy_N01 (sopts : ServerTlsOpts) : List OcspBinding :=
  let c0 : List OcspBinding :=
    if sopts.topLevelTlsConfig then [⟨.client, sopts.topLevelOpts⟩] else []
  let c1 : List OcspBinding :=
    if sopts.wsTlsConfig then c0 ++ [⟨.websocket, sopts.wsOpts⟩] else c0
  let c2 : List OcspBinding :=
    if sopts.mqttTlsConfig then c1 ++ [⟨.mqtt, sopts.topLevelOpts⟩] else c1
  if sopts.clusterTlsConfig then c2 ++ [⟨.cluster, sopts.clusterOpts⟩] else c2

def findMqttBinding (bs : List OcspBinding) : Option TlsConfigOpts :=
  match bs with
  | [] => none
  | b :: rest =>
    match b.slot with
    | .mqtt => some b.opts
    | .client => findMqttBinding rest
    | .websocket => findMqttBinding rest
    | .cluster => findMqttBinding rest

/-! ### N02 (GHSA-q57r-qh7g-9wgm): Cross-Listener Empty-Password Cert-Mapped Users (`server/auth.go`) -/

inductive ConnType where
  | standard
  | websocket
  | mqtt
  | mqttWS
  | leafnode
  | leafnodeWS
  | inProcess
  deriving DecidableEq, Repr

def connTypeTag : ConnType → Nat
  | .standard => 0
  | .websocket => 1
  | .mqtt => 2
  | .mqttWS => 3
  | .leafnode => 4
  | .leafnodeWS => 5
  | .inProcess => 6

def connTypeEq (a b : ConnType) : Bool :=
  Nat.beq (connTypeTag a) (connTypeTag b)

def anyConnTypeEq (ct : ConnType) : List ConnType → Bool
  | [] => false
  | x :: rest => connTypeEq ct x || anyConnTypeEq ct rest

def connTypePermitted (allowed : List ConnType) (ct : ConnType) : Bool :=
  match allowed with
  | [] => true
  | x :: rest => anyConnTypeEq ct (x :: rest)

structure ListenerOptions where
  tlsMap : Bool
  dontListen : Bool
  wsTlsMap : Bool
  wsPortActive : Bool
  wsTlsConfig : Bool
  wsRequestClientCert : Bool
  mqttTlsMap : Bool
  mqttPortActive : Bool
  leafTlsMap : Bool
  leafPortActive : Bool
  leafHasOwnCreds : Bool
  noAuthUser : Option Nat
  deriving DecidableEq, Repr

structure UserRecord where
  uid : Nat
  hasPassword : Bool
  passwordHash : Nat
  proxyRequired : Bool
  allowedConnTypes : List ConnType
  deriving DecidableEq, Repr

/-- Exact v2.15.4 `Options.wsCanMapCerts` (`server/auth.go`). -/
def wsCanMapCerts (o : ListenerOptions) : Bool :=
  o.wsPortActive && o.wsTlsConfig && o.wsRequestClientCert

/-- Exact v2.15.4 `Options.canTLSMap` (`server/auth.go`). -/
def canTLSMap (o : ListenerOptions) (u : UserRecord) : Bool :=
  let allowed (ct : ConnType) := connTypePermitted u.allowedConnTypes ct
  let stdMaps := o.tlsMap && !o.dontListen && allowed .standard
  let wsMaps := o.wsTlsMap && o.wsPortActive && allowed .websocket
  let mqttMaps :=
    o.mqttTlsMap && o.mqttPortActive &&
    (allowed .mqtt || (wsCanMapCerts o && allowed .mqttWS))
  let leafMaps :=
    o.leafTlsMap && o.leafPortActive && !o.leafHasOwnCreds &&
    (allowed .leafnode || (wsCanMapCerts o && allowed .leafnodeWS))
  stdMaps || wsMaps || mqttMaps || leafMaps

def isNoAuthUser (o : ListenerOptions) (uid : Nat) : Bool :=
  match o.noAuthUser with
  | some nid => nid == uid
  | none => false

def comparePasswords (uHasPwd : Bool) (uHash : Nat) (cHasPwd : Bool) (cHash : Nat) : Bool :=
  if !uHasPwd then !cHasPwd
  else cHasPwd && (uHash == cHash)

/-- Exact v2.15.4 user-table password auth gate (`server/auth.go:processClientOrLeafAuthentication`). -/
def authUserPasswordPath (o : ListenerOptions) (u : UserRecord)
    (connTlsMap trustedProxy clientHasPwd : Bool) (clientPwdHash : Nat) : Bool :=
  if u.proxyRequired && !trustedProxy then
    false
  else if !connTlsMap && !u.hasPassword && !isNoAuthUser o u.uid && canTLSMap o u then
    false
  else
    comparePasswords u.hasPassword u.passwordHash clientHasPwd clientPwdHash

/-- Pre-fix N02 buggy auth path (omitted `!connTlsMap && canTLSMap` guard). -/
def authUserPasswordPath_buggy_N02 (_o : ListenerOptions) (u : UserRecord)
    (_connTlsMap trustedProxy clientHasPwd : Bool) (clientPwdHash : Nat) : Bool :=
  if u.proxyRequired && !trustedProxy then
    false
  else
    comparePasswords u.hasPassword u.passwordHash clientHasPwd clientPwdHash

/-! ### N03 (GHSA-65q4-982r-rm5c): OCSP Response Serial Number Binding (`server/ocsp.go`, `ocsp_peer.go`) -/

inductive OcspCertStatus where
  | good
  | revoked
  | unknown
  deriving DecidableEq, Repr

structure CertInfo where
  serial : Nat
  issuerId : Nat
  subjectId : Nat
  deriving DecidableEq, Repr

structure OcspResp where
  respSerial : Nat
  issuerId : Nat
  sigValid : Bool
  delegationValid : Bool
  current : Bool
  status : OcspCertStatus
  deriving DecidableEq, Repr

/-- Exact v2.15.4 `ocsp.ParseResponseForCert(raw, leaf, issuer)` validation. -/
def parseResponseForCert (resp : OcspResp) (leaf : CertInfo) : Bool :=
  resp.sigValid && (resp.issuerId == leaf.issuerId) && (resp.respSerial == leaf.serial)

/-- Exact v2.15.4 `OCSPMonitor.parseStatus` & `Server.certOCSPGood` predicate. -/
def evalOcspGood (resp : OcspResp) (leaf : CertInfo) : Bool :=
  parseResponseForCert resp leaf && resp.delegationValid && resp.current &&
  match resp.status with
  | .good => true
  | .revoked => false
  | .unknown => false

/-- Pre-fix N03 buggy `ocsp.ParseResponse(raw, issuer)` (omitted leaf serial check). -/
def evalOcspGood_buggy_N03 (resp : OcspResp) (leaf : CertInfo) : Bool :=
  resp.sigValid && (resp.issuerId == leaf.issuerId) &&
  resp.delegationValid && resp.current &&
  match resp.status with
  | .good => true
  | .revoked => false
  | .unknown => false

end NatsCodeCert.Spec.OcspListener
