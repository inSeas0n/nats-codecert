/-
  NatsCodeCert.Spec.AuthCallout — Tier-2 Executable Model for Pillar II (N04–N09)
  Target: nats-io/nats-server v2.15.4 (parser.go, accounts.go, auth.go, auth_callout.go, jwt.go, opts.go, client.go)
  Pure-Init Lean 4.37.0 (zero Mathlib, axiom ceiling <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import NatsCodeCert.Spec.OcspListener

namespace NatsCodeCert.Spec.AuthCallout

open NatsCodeCert.Spec.OcspListener

/-! ### N04 (GHSA-g9p6-654w-mr9v): Pre-CONNECT `PING`-First `no_auth_user` Pipeline (`server/parser.go`) -/

structure PingFirstCtx where
  noAuthUserExists : Bool
  proxyRequired : Bool
  connTypeAllowed : Bool
  hasAuthCallout : Bool
  calloutAuthorized : Bool
  deriving DecidableEq, Repr

structure PingFirstResult where
  authorized : Bool
  ranAuthPipeline : Bool
  timerCleared : Bool
  connectReceived : Bool
  deriving DecidableEq, Repr

/-- Exact v2.15.4 `client.parse` `PING`-first `no_auth_user` handling (`server/parser.go:190-204`). -/
def handlePingFirstNoAuth (ctx : PingFirstCtx) : PingFirstResult :=
  if ctx.noAuthUserExists && !ctx.proxyRequired && ctx.connTypeAllowed then
    let authOk := !ctx.hasAuthCallout || ctx.calloutAuthorized
    { authorized := authOk
      ranAuthPipeline := true
      timerCleared := true
      connectReceived := true }
  else
    { authorized := false
      ranAuthPipeline := false
      timerCleared := false
      connectReceived := false }

/-- Pre-fix N04 buggy `PING`-first path (registered user directly without `checkAuthentication`). -/
def handlePingFirstNoAuth_buggy_N04 (ctx : PingFirstCtx) : PingFirstResult :=
  if ctx.noAuthUserExists && !ctx.proxyRequired && ctx.connTypeAllowed then
    { authorized := true
      ranAuthPipeline := false
      timerCleared := true
      connectReceived := true }
  else
    { authorized := false
      ranAuthPipeline := false
      timerCleared := false
      connectReceived := false }

/-! ### N05 (GHSA-vqv6-8g5v-c9c4): Auth-Callout `auth_users` Identity Binding (`server/auth.go`, `accounts.go`) -/

inductive AuthenticatedCred where
  | jwtSub (sub : Nat)
  | nkeyId (nk : Nat)
  | userName (uname : Nat)
  | singleUser (uname : Nat)
  | unauthenticated
  deriving DecidableEq, Repr

structure CalloutBypassCtx where
  rawClientSuppliedUser : Option Nat
  cred : AuthenticatedCred
  hasToken : Bool
  authUsers : List Nat
  deriving DecidableEq, Repr

/-- Exact v2.15.4 authenticated user ID extraction (`server/auth.go:766-780`). -/
def authenticatedUserId (cred : AuthenticatedCred) (hasToken : Bool) : Option Nat :=
  match cred with
  | .jwtSub s => some s
  | .nkeyId k => some k
  | .userName u => some u
  | .singleUser u => if !hasToken then some u else none
  | .unauthenticated => none

def listContainsNat (xs : List Nat) (v : Nat) : Bool :=
  match xs with
  | [] => false
  | x :: rest => (x == v) || listContainsNat rest v

/-- Exact v2.15.4 `skip` check for auth-callout `auth_users` exemption. -/
def shouldSkipAuthCallout (ctx : CalloutBypassCtx) : Bool :=
  match authenticatedUserId ctx.cred ctx.hasToken with
  | some uid => listContainsNat ctx.authUsers uid
  | none => false

/-- Pre-fix N05 buggy `skip` check using untrusted `c.getRawAuthUser()`. -/
def shouldSkipAuthCallout_buggy_N05 (ctx : CalloutBypassCtx) : Bool :=
  match ctx.rawClientSuppliedUser with
  | some rawId => listContainsNat ctx.authUsers rawId
  | none => false

/-! ### N06 (GHSA-2wxw-wgx7-4ffx): Scoped Template `ProxyRequired` Post-Merge (`server/auth.go`, `auth_callout.go`) -/

structure ScopedProxyCtx where
  baseProxyRequired : Bool
  templateProxyRequired : Bool
  trustedProxy : Bool
  isCalloutPath : Bool
  deriving DecidableEq, Repr

def mergedProxyRequired (base tmpl : Bool) : Bool :=
  base || tmpl

/-- Exact v2.15.4 post-template `ProxyRequired` enforcement in JWT & callout paths. -/
def checkScopedProxy (ctx : ScopedProxyCtx) : Bool :=
  !(mergedProxyRequired ctx.baseProxyRequired ctx.templateProxyRequired && !ctx.trustedProxy)

/-- Pre-fix N06 buggy check (checked `ProxyRequired` only before scoped template merge). -/
def checkScopedProxy_buggy_N06 (ctx : ScopedProxyCtx) : Bool :=
  !(ctx.baseProxyRequired && !ctx.trustedProxy)

/-! ### N07 (GHSA-724w-jvcm-4c58): Two-Stage Callout `AllowedConnectionTypes` Enforcement (`server/auth_callout.go`) -/

structure CalloutConnTypeCtx where
  clientConnType : ConnType
  baseAllowed : List ConnType
  templateAllowed : List ConnType
  deriving DecidableEq, Repr

structure CalloutAssignedState where
  clientConnType : ConnType
  effectiveAllowed : List ConnType
  deriving DecidableEq, Repr

def effectiveAllowedConnTypes (base tmpl : List ConnType) : List ConnType :=
  match tmpl with
  | [] => base
  | x :: rest => x :: rest

/-- Stage 1 (`assignAccountAndPermissions`): merges scoped signing-key template limits. -/
def stage1AssignAccountAndPerms (ctx : CalloutConnTypeCtx) : CalloutAssignedState :=
  { clientConnType := ctx.clientConnType
    effectiveAllowed := effectiveAllowedConnTypes ctx.baseAllowed ctx.templateAllowed }

/-- Stage 2 (`getExpirationAndAllowedConnections`): enforces `c.connectionTypeAllowed` post-template. -/
def stage2CheckConnType (st : CalloutAssignedState) : Bool :=
  connTypePermitted st.effectiveAllowed st.clientConnType

/-- Exact v2.15.4 two-stage callout connection-type pipeline (`server/auth_callout.go:435-448`). -/
def calloutConnTypeAdmitted (ctx : CalloutConnTypeCtx) : Bool :=
  stage2CheckConnType (stage1AssignAccountAndPerms ctx)

/-- Pre-fix N07 buggy callout path (never checked `c.connectionTypeAllowed(allowedConnTypes)`). -/
def calloutConnTypeAdmitted_buggy_N07 (_ctx : CalloutConnTypeCtx) : Bool :=
  true

/-! ### N08 (GHSA-p29q-ccgc-hcg7): Callout User JWT `Src` CIDR Enforcement (`server/auth_callout.go`, `jwt.go`) -/

structure Cidr4 where
  netAddr : Nat
  prefixLen : Nat
  deriving DecidableEq, Repr

def cidrValid (c : Cidr4) : Bool :=
  Nat.ble c.prefixLen 32

/-- Exact 32-bit IPv4 prefix membership matching `net.ParseCIDR(cidr).Contains(ip)`. -/
def ipv4InCidr (ip : Nat) (c : Cidr4) : Bool :=
  if c.prefixLen == 0 then
    true
  else if !cidrValid c then
    false
  else
    let shift := 32 - c.prefixLen
    (ip / (2 ^ shift)) == (c.netAddr / (2 ^ shift))

/-- Mirrors Go `validateSrc` loop (`server/jwt.go:436-443`): aborts `false` immediately on any invalid CIDR. -/
def anyCidrContains (cidrs : List Cidr4) (ip : Nat) : Bool :=
  match cidrs with
  | [] => false
  | c :: rest =>
    if !cidrValid c then false
    else if ipv4InCidr ip c then true
    else anyCidrContains rest ip

/-- Exact v2.15.4 `validateSrc(arc, c.host)` invoked inside `processClientOrLeafCallout`. -/
def validateSrc (srcCidrs : List Cidr4) (clientIp : Option Nat) : Bool :=
  match srcCidrs with
  | [] => true
  | c :: rest =>
    match clientIp with
    | none => false
    | some ip => anyCidrContains (c :: rest) ip

def calloutValidateSrc (srcCidrs : List Cidr4) (clientIp : Option Nat) : Bool :=
  validateSrc srcCidrs clientIp

/-- Pre-fix N08 buggy callout path (omitted `validateSrc`). -/
def calloutValidateSrc_buggy_N08 (_srcCidrs : List Cidr4) (_clientIp : Option Nat) : Bool :=
  true

/-! ### N09 (GHSA-7mrx-vpq7-fhmp): Auth-Callout Subject Deny, `$G` Default & Refresh Persistence -/

structure AuthClientState where
  configuredAccountEmpty : Bool
  accountIsGlobal : Bool
  externalAuthActive : Bool
  isAuthServiceUser : Bool
  pubDeniedReqAuth : Bool
  subDeniedReqAuth : Bool
  pubDeniedReplyInbox : Bool
  subDeniedReplyInbox : Bool
  deriving DecidableEq, Repr

/-- Exact v2.15.4 `setBaselineOptions` programmatic `$G` defaulting (`server/opts.go:6382`). -/
def inAuthCalloutAccount (st : AuthClientState) : Bool :=
  st.externalAuthActive || (st.configuredAccountEmpty && st.accountIsGlobal)

/-- Exact v2.15.4 `client.denyAuthCalloutSubjects(authUser)` (`server/auth_callout.go:630`). -/
def applyDenyAuthCalloutSubjects (st : AuthClientState) : AuthClientState :=
  if !inAuthCalloutAccount st then
    st
  else if st.isAuthServiceUser then
    { st with pubDeniedReqAuth := true }
  else
    { st with
      pubDeniedReqAuth := true
      subDeniedReqAuth := true
      pubDeniedReplyInbox := true
      subDeniedReplyInbox := true }

/-- Exact v2.15.4 `client.updateDefaultPermissions` refresh restoring auth-callout denies (`server/client.go:1127`). -/
def updateDefaultPermsStep (st : AuthClientState) (_clearToNil : Bool) : AuthClientState :=
  let reset : AuthClientState :=
    { st with
      pubDeniedReqAuth := false
      subDeniedReqAuth := false
      pubDeniedReplyInbox := false
      subDeniedReplyInbox := false }
  applyDenyAuthCalloutSubjects reset

/-- Pre-fix N09a buggy deny helper (only denied `pub` on `$SYS.REQ.USER.AUTH`, not `sub` or `$SYS._INBOX.>`). -/
def applyDenyAuthCalloutSubjects_buggy_N09a (st : AuthClientState) : AuthClientState :=
  if !inAuthCalloutAccount st then
    st
  else
    { st with pubDeniedReqAuth := true }

/-- Pre-fix N09b buggy account match (failed to default empty programmatic `opts.AuthCallout.Account` to `$G`). -/
def inAuthCalloutAccount_buggy_N09b (st : AuthClientState) : Bool :=
  st.externalAuthActive

/-- Pre-fix N09c buggy `updateDefaultPermissions` (dropped auth-callout denies without restoring them). -/
def updateDefaultPermsStep_buggy_N09c (st : AuthClientState) (_clearToNil : Bool) : AuthClientState :=
  { st with
    pubDeniedReqAuth := false
    subDeniedReqAuth := false
    pubDeniedReplyInbox := false
    subDeniedReplyInbox := false }

/-- Compositional transition system over `ConstellationCore.Protocol.TransSys` for N09 reachability. -/
def authCalloutTransSys : ConstellationCore.Protocol.TransSys AuthClientState where
  init s := ∃ s0, s = applyDenyAuthCalloutSubjects s0
  step s s' := ∃ clearToNil : Bool, s' = updateDefaultPermsStep s clearToNil

end NatsCodeCert.Spec.AuthCallout
