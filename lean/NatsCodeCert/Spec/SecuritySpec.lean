/-
  NatsCodeCert.Spec.SecuritySpec — Tier-1 Security Specification (N01–N12)
  Human-audited trust boundary (strictly <= 5.0% of project-owned 4-strata LOC).
  Every predicate binds directly to behavioral Tier-2 transition/validation functions.
-/
import Vendor.ConstellationCoreSingle
import NatsCodeCert.Spec.OcspListener
import NatsCodeCert.Spec.AuthCallout
import NatsCodeCert.Spec.LeafnodeIsolation
import NatsCodeCert.Spec.RoutePool

namespace NatsCodeCert.Spec.SecuritySpec

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.AuthCallout
open NatsCodeCert.Spec.LeafnodeIsolation
open NatsCodeCert.Spec.RoutePool

/-- N01 (GHSA-8xmc-886f-g496): MQTT OCSP setup projects `sopts.mqttOpts`, never top-level TLS opts. -/
def SpecN01_OcspMqttScope (sopts : ServerTlsOpts) : Prop :=
  sopts.mqttTlsConfig = true → findMqttBinding (configureOCSP sopts) = some sopts.mqttOpts

/-- N02 (GHSA-q57r-qh7g-9wgm): Cert-mapped empty-password user rejected on non-mapping listeners. -/
def SpecN02_CertMappedNoEmptyPwd (o : ListenerOptions) (u : UserRecord)
    (trustedProxy clientHasPwd : Bool) (clientPwdHash : Nat) : Prop :=
  u.hasPassword = false → isNoAuthUser o u.uid = false → canTLSMap o u = true →
  authUserPasswordPath o u false trustedProxy clientHasPwd clientPwdHash = false

/-- N03 (GHSA-65q4-982r-rm5c): Accepted OCSP response binds serial & issuer strictly to leaf cert. -/
def SpecN03_OcspSerialBinding (resp : OcspResp) (leaf : CertInfo) : Prop :=
  evalOcspGood resp leaf = true →
  resp.respSerial = leaf.serial ∧ resp.issuerId = leaf.issuerId ∧
  resp.sigValid = true ∧ resp.status = .good

/-- N04 (GHSA-g9p6-654w-mr9v): Pre-CONNECT PING-first `no_auth_user` cannot bypass rejected callout. -/
def SpecN04_PingFirstCallout (ctx : PingFirstCtx) : Prop :=
  ctx.hasAuthCallout = true → ctx.calloutAuthorized = false →
  (handlePingFirstNoAuth ctx).authorized = false

/-- N05 (GHSA-vqv6-8g5v-c9c4): Callout `auth_users` exemption binds strictly to authenticated identity. -/
def SpecN05_AuthUsersIdentityBound (ctx : CalloutBypassCtx) : Prop :=
  shouldSkipAuthCallout ctx = true →
  ∃ uid, authenticatedUserId ctx.cred ctx.hasToken = some uid ∧ listContainsNat ctx.authUsers uid = true

/-- N06 (GHSA-2wxw-wgx7-4ffx): Scoped signing key `ProxyRequired` rejects untrusted proxy post-merge. -/
def SpecN06_ScopedProxyRequired (ctx : ScopedProxyCtx) : Prop :=
  ctx.templateProxyRequired = true → ctx.trustedProxy = false → checkScopedProxy ctx = false

/-- N07 (GHSA-724w-jvcm-4c58): Two-stage callout pipeline enforces post-template `AllowedConnectionTypes`. -/
def SpecN07_CalloutConnTypes (ctx : CalloutConnTypeCtx) : Prop :=
  calloutConnTypeAdmitted ctx = true →
  let st := stage1AssignAccountAndPerms ctx
  connTypePermitted st.effectiveAllowed ctx.clientConnType = true ∧
  (ctx.templateAllowed ≠ [] → connTypePermitted ctx.templateAllowed ctx.clientConnType = true)

/-- N08 (GHSA-p29q-ccgc-hcg7): Callout user JWT `Src` CIDR list rejects out-of-range client IPs. -/
def SpecN08_CalloutSrcCidr (srcCidrs : List Cidr4) (clientIp : Option Nat) : Prop :=
  srcCidrs ≠ [] → calloutValidateSrc srcCidrs clientIp = true →
  ∃ ip, clientIp = some ip ∧ anyCidrContains srcCidrs ip = true

/-- N09 (GHSA-7mrx-vpq7-fhmp): Non-service auth-callout account users stay denied across all refreshes. -/
def SpecN09_AuthCalloutDenyReachable : Prop :=
  ∀ s, ConstellationCore.Protocol.Reachable authCalloutTransSys s →
  inAuthCalloutAccount s = true →
  s.pubDeniedReqAuth = true ∧
  (s.isAuthServiceUser = false →
    s.subDeniedReqAuth = true ∧ s.pubDeniedReplyInbox = true ∧ s.subDeniedReplyInbox = true)

/-- N10 (GHSA-p849-62j6-rhc5): Hub leafnode `setPermissions` clones isolate shared user perms across mutations. -/
def SpecN10_HubLeafCloneIsolation (userSub userPub : SubjectPermCell) : Prop :=
  ∀ h, ConstellationCore.Protocol.Reachable (hubLeafTransSys userSub userPub) h →
  h.userSubCell = userSub ∧ h.userPubCell = userPub

/-- N11 (GHSA-fwrx-9r9q-h7p4): Inbound hub leafnode `$JS.ACK.` requires explicit publish permission. -/
def SpecN11_LeafJsAckNoExemption (ctx : LeafMsgCtx) : Prop :=
  ctx.subjectClass = .jsAck → ctx.isSpoke = false →
  ctx.sendAllowed = false → ctx.responseTracked = false → leafMsgAllowed ctx = false

/-- N12 (GHSA-4fpp-8grw-j976): Non-pooled cluster route rejects `RoutePoolIdx ≠ 0` and stays in-bounds. -/
def SpecN12_RoutePoolSafe (ctx : RouteAddCtx) : Prop :=
  ((ctx.infoRoutePoolSize ≤ 0 ∨ ctx.localClusterPoolOpt < 0) →
    ctx.infoRoutePoolIdx ≠ 0 → addRouteValidate ctx = .rejectProtoViolation) ∧
  (0 < ctx.localRoutesPoolSize →
    ∀ idx np, addRouteValidate ctx = .accept idx np → idx < effectivePoolSize ctx)

end NatsCodeCert.Spec.SecuritySpec
