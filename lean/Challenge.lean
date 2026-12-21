import NatsCodeCert

/-
  Challenge.lean — Palomar 5-Kernel Challenge Umbrella for NatsCodeCert (`nats-io/nats-server v2.15.4`).
  Restates all 12 advisory soundness theorems, unified master soundness, and 12/12 BugInjection disproofs
  as anonymous `example`s and pins fully-qualified `#print axioms` strictly `<= {propext}`
  (ZERO Classical.choice, ZERO Quot.sound, ZERO sorryAx).
-/

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.AuthCallout
open NatsCodeCert.Spec.LeafnodeIsolation
open NatsCodeCert.Spec.RoutePool
open NatsCodeCert.Spec.SecuritySpec

example (sopts : ServerTlsOpts) : SpecN01_OcspMqttScope sopts :=
  NatsCodeCert.Proofs.OcspListenerProofs.n01_ocsp_mqtt_scope_sound sopts

example (o : ListenerOptions) (u : UserRecord) (tp chp : Bool) (cph : Nat) :
    SpecN02_CertMappedNoEmptyPwd o u tp chp cph :=
  NatsCodeCert.Proofs.OcspListenerProofs.n02_cert_mapped_empty_pwd_rejected o u tp chp cph

example (resp : OcspResp) (leaf : CertInfo) : SpecN03_OcspSerialBinding resp leaf :=
  NatsCodeCert.Proofs.OcspListenerProofs.n03_ocsp_serial_binding_sound resp leaf

example (ctx : PingFirstCtx) : SpecN04_PingFirstCallout ctx :=
  NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_callout_sound ctx

example (ctx : CalloutBypassCtx) : SpecN05_AuthUsersIdentityBound ctx :=
  NatsCodeCert.Proofs.AuthCalloutProofs.n05_auth_users_identity_bound_sound ctx

example (ctx : ScopedProxyCtx) : SpecN06_ScopedProxyRequired ctx :=
  NatsCodeCert.Proofs.AuthCalloutProofs.n06_scoped_proxy_required_sound ctx

example (ctx : CalloutConnTypeCtx) : SpecN07_CalloutConnTypes ctx :=
  NatsCodeCert.Proofs.AuthCalloutProofs.n07_callout_conn_types_sound ctx

example (srcCidrs : List Cidr4) (clientIp : Option Nat) :
    SpecN08_CalloutSrcCidr srcCidrs clientIp :=
  NatsCodeCert.Proofs.AuthCalloutProofs.n08_callout_src_cidr_sound srcCidrs clientIp

example : SpecN09_AuthCalloutDenyReachable :=
  NatsCodeCert.Proofs.AuthCalloutProofs.n09_auth_callout_deny_reachable_sound

example (userSub userPub : SubjectPermCell) :
    SpecN10_HubLeafCloneIsolation userSub userPub :=
  NatsCodeCert.Proofs.LeafnodeIsolationProofs.n10_hub_leaf_clone_isolation_sound userSub userPub

example (ctx : LeafMsgCtx) : SpecN11_LeafJsAckNoExemption ctx :=
  NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_leaf_js_ack_no_exemption_sound ctx

example (ctx : RouteAddCtx) : SpecN12_RoutePoolSafe ctx :=
  NatsCodeCert.Proofs.RoutePoolProofs.n12_route_pool_safe_sound ctx

example
    (sopts : ServerTlsOpts)
    (o : ListenerOptions) (u : UserRecord) (tp chp : Bool) (cph : Nat)
    (resp : OcspResp) (leaf : CertInfo)
    (pctx : PingFirstCtx)
    (bctx : CalloutBypassCtx)
    (sctx : ScopedProxyCtx)
    (cctx : CalloutConnTypeCtx)
    (srcCidrs : List Cidr4) (clientIp : Option Nat)
    (userSub userPub : SubjectPermCell)
    (lctx : LeafMsgCtx)
    (rctx : RouteAddCtx) :
    SpecN01_OcspMqttScope sopts ∧
    SpecN02_CertMappedNoEmptyPwd o u tp chp cph ∧
    SpecN03_OcspSerialBinding resp leaf ∧
    SpecN04_PingFirstCallout pctx ∧
    SpecN05_AuthUsersIdentityBound bctx ∧
    SpecN06_ScopedProxyRequired sctx ∧
    SpecN07_CalloutConnTypes cctx ∧
    SpecN08_CalloutSrcCidr srcCidrs clientIp ∧
    SpecN09_AuthCalloutDenyReachable ∧
    SpecN10_HubLeafCloneIsolation userSub userPub ∧
    SpecN11_LeafJsAckNoExemption lctx ∧
    SpecN12_RoutePoolSafe rctx :=
  NatsCodeCert.Proofs.MasterSoundness.nats_server_v2_15_4_master_soundness
    sopts o u tp chp cph resp leaf pctx bctx sctx cctx srcCidrs clientIp userSub userPub lctx rctx

example :
    ¬ (∀ sopts : ServerTlsOpts, sopts.mqttTlsConfig = true →
      findMqttBinding (configureOCSP_buggy_N01 sopts) = some sopts.mqttOpts) :=
  NatsCodeCert.BugInjection.Historical.N01.n01_disproof_buggy_violates_spec

example :
    ¬ (∀ (o : ListenerOptions) (u : UserRecord) (tp chp : Bool) (cph : Nat),
      u.hasPassword = false → isNoAuthUser o u.uid = false → canTLSMap o u = true →
      authUserPasswordPath_buggy_N02 o u false tp chp cph = false) :=
  NatsCodeCert.BugInjection.Historical.N02.n02_disproof_buggy_violates_spec

example :
    ¬ (∀ (resp : OcspResp) (leaf : CertInfo),
      evalOcspGood_buggy_N03 resp leaf = true → resp.respSerial = leaf.serial) :=
  NatsCodeCert.BugInjection.Historical.N03.n03_disproof_buggy_violates_spec

example :
    ¬ (∀ ctx : PingFirstCtx, ctx.hasAuthCallout = true → ctx.calloutAuthorized = false →
      (handlePingFirstNoAuth_buggy_N04 ctx).authorized = false) :=
  NatsCodeCert.BugInjection.Historical.N04.n04_disproof_buggy_violates_spec

example :
    ¬ (∀ ctx : CalloutBypassCtx, shouldSkipAuthCallout_buggy_N05 ctx = true →
      ∃ uid, authenticatedUserId ctx.cred ctx.hasToken = some uid ∧
        listContainsNat ctx.authUsers uid = true) :=
  NatsCodeCert.BugInjection.Historical.N05.n05_disproof_buggy_violates_spec

example :
    ¬ (∀ ctx : ScopedProxyCtx, ctx.templateProxyRequired = true → ctx.trustedProxy = false →
      checkScopedProxy_buggy_N06 ctx = false) :=
  NatsCodeCert.BugInjection.Historical.N06.n06_disproof_buggy_violates_spec

example :
    ¬ (∀ ctx : CalloutConnTypeCtx, calloutConnTypeAdmitted_buggy_N07 ctx = true →
      connTypePermitted (effectiveAllowedConnTypes ctx.baseAllowed ctx.templateAllowed) ctx.clientConnType = true) :=
  NatsCodeCert.BugInjection.Historical.N07.n07_disproof_buggy_violates_spec

example :
    ¬ (∀ (cs : List Cidr4) (ip : Option Nat), cs ≠ [] →
      calloutValidateSrc_buggy_N08 cs ip = true →
      ∃ a, ip = some a ∧ anyCidrContains cs a = true) :=
  NatsCodeCert.BugInjection.Historical.N08.n08_disproof_buggy_violates_spec

example :
    ¬ (∀ s : AuthClientState, inAuthCalloutAccount s = true → s.isAuthServiceUser = false →
      (applyDenyAuthCalloutSubjects_buggy_N09a s).subDeniedReqAuth = true ∧
      (updateDefaultPermsStep_buggy_N09c (applyDenyAuthCalloutSubjects s) true).pubDeniedReqAuth = true) :=
  NatsCodeCert.BugInjection.Historical.N09.n09_disproof_buggy_violates_spec

example :
    ¬ (∀ (sub pub : SubjectPermCell) (di de : Nat),
      (appendHubDeny (initHubLeafPerms_buggy_N10 sub pub) di de).userSubCell = sub) :=
  NatsCodeCert.BugInjection.Historical.N10.n10_disproof_buggy_violates_spec

example :
    ¬ (∀ ctx : LeafMsgCtx, ctx.subjectClass = .jsAck → ctx.isSpoke = false →
      ctx.sendAllowed = false → ctx.responseTracked = false →
      leafMsgAllowed_buggy_N11 ctx = false) :=
  NatsCodeCert.BugInjection.Historical.N11.n11_disproof_buggy_violates_spec

example :
    ¬ (∀ (ctx : RouteAddCtx) (idx : Int) (np : Bool),
      0 < ctx.localRoutesPoolSize →
      addRouteValidate_buggy_N12 ctx = .acceptRaw idx np →
      rawIdxInBounds ctx idx) :=
  NatsCodeCert.BugInjection.Historical.N12.n12_disproof_buggy_violates_bounds

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n01_ocsp_mqtt_scope_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n01_ocsp_mqtt_scope_sound

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_cert_mapped_empty_pwd_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_cert_mapped_empty_pwd_rejected

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n03_ocsp_serial_binding_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n03_ocsp_serial_binding_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_callout_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_callout_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n05_auth_users_identity_bound_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n05_auth_users_identity_bound_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n06_scoped_proxy_required_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n06_scoped_proxy_required_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n07_callout_conn_types_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n07_callout_conn_types_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n08_callout_src_cidr_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n08_callout_src_cidr_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n09_auth_callout_deny_reachable_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n09_auth_callout_deny_reachable_sound

/-- info: 'NatsCodeCert.Proofs.LeafnodeIsolationProofs.n10_hub_leaf_clone_isolation_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.LeafnodeIsolationProofs.n10_hub_leaf_clone_isolation_sound

/-- info: 'NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_leaf_js_ack_no_exemption_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_leaf_js_ack_no_exemption_sound

/-- info: 'NatsCodeCert.Proofs.RoutePoolProofs.n12_route_pool_safe_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.RoutePoolProofs.n12_route_pool_safe_sound

/-- info: 'NatsCodeCert.Proofs.MasterSoundness.nats_server_v2_15_4_master_soundness' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.MasterSoundness.nats_server_v2_15_4_master_soundness

/-- info: 'NatsCodeCert.BugInjection.Historical.N01.n01_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N01.n01_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N02.n02_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N02.n02_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N03.n03_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N03.n03_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N04.n04_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N04.n04_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N05.n05_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N05.n05_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N06.n06_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N06.n06_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N07.n07_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N07.n07_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N08.n08_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N08.n08_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N09.n09_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N09.n09_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N10.n10_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N10.n10_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N11.n11_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N11.n11_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N12.n12_disproof_buggy_violates_bounds' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N12.n12_disproof_buggy_violates_bounds
