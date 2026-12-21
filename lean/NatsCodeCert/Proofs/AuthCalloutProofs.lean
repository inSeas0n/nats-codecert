/-
  NatsCodeCert.Proofs.AuthCalloutProofs — Disjoint Proofs for Pillar II (N04–N09)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import NatsCodeCert.Spec.AuthCallout
import NatsCodeCert.Spec.SecuritySpec

namespace NatsCodeCert.Proofs.AuthCalloutProofs

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.AuthCallout
open NatsCodeCert.Spec.SecuritySpec

/-! ### N04 (GHSA-g9p6-654w-mr9v): Pre-CONNECT `PING`-First `no_auth_user` Soundness -/

theorem n04_ping_first_callout_sound (ctx : PingFirstCtx) :
    SpecN04_PingFirstCallout ctx := by
  intro hcallout hrej
  unfold handlePingFirstNoAuth
  rw [hcallout, hrej]
  cases h1 : ctx.noAuthUserExists <;>
  cases h2 : ctx.proxyRequired <;>
  cases h3 : ctx.connTypeAllowed <;>
  rfl

theorem n04_ping_first_runs_pipeline_and_clears_timer (ctx : PingFirstCtx)
    (hex : ctx.noAuthUserExists = true) (hpr : ctx.proxyRequired = false)
    (hct : ctx.connTypeAllowed = true) :
    (handlePingFirstNoAuth ctx).ranAuthPipeline = true ∧
    (handlePingFirstNoAuth ctx).timerCleared = true ∧
    (handlePingFirstNoAuth ctx).connectReceived = true := by
  unfold handlePingFirstNoAuth
  rw [hex, hpr, hct]
  exact ⟨rfl, rfl, rfl⟩

theorem n04_ping_first_accepted_when_callout_approves (ctx : PingFirstCtx)
    (hex : ctx.noAuthUserExists = true) (hpr : ctx.proxyRequired = false)
    (hct : ctx.connTypeAllowed = true) (happ : ctx.calloutAuthorized = true) :
    (handlePingFirstNoAuth ctx).authorized = true := by
  unfold handlePingFirstNoAuth
  rw [hex, hpr, hct, happ]
  cases ctx.hasAuthCallout <;> rfl

/-! ### N05 (GHSA-vqv6-8g5v-c9c4): Auth-Callout `auth_users` Identity Binding Soundness -/

theorem n05_auth_users_identity_bound_sound (ctx : CalloutBypassCtx) :
    SpecN05_AuthUsersIdentityBound ctx := by
  intro hskip
  unfold shouldSkipAuthCallout at hskip
  cases hauth : authenticatedUserId ctx.cred ctx.hasToken with
  | none => rw [hauth] at hskip; contradiction
  | some uid =>
    rw [hauth] at hskip
    exact ⟨uid, rfl, hskip⟩

theorem n05_raw_client_user_noninterference (ctx : CalloutBypassCtx) (spoof : Option Nat) :
    shouldSkipAuthCallout { ctx with rawClientSuppliedUser := spoof } =
    shouldSkipAuthCallout ctx := rfl

theorem n05_unauthenticated_never_skips (raw : Option Nat) (hasToken : Bool) (aus : List Nat) :
    shouldSkipAuthCallout ⟨raw, .unauthenticated, hasToken, aus⟩ = false := rfl

theorem n05_single_user_with_token_never_skips (raw : Option Nat) (u : Nat) (aus : List Nat) :
    shouldSkipAuthCallout ⟨raw, .singleUser u, true, aus⟩ = false := rfl

/-! ### N06 (GHSA-2wxw-wgx7-4ffx): Scoped Template `ProxyRequired` Monotonicity -/

theorem n06_scoped_proxy_required_sound (ctx : ScopedProxyCtx) :
    SpecN06_ScopedProxyRequired ctx := by
  intro htmpl huntrusted
  unfold checkScopedProxy mergedProxyRequired
  rw [htmpl, huntrusted]
  cases ctx.baseProxyRequired <;> rfl

theorem n06_base_proxy_required_preserved (ctx : ScopedProxyCtx)
    (hbase : ctx.baseProxyRequired = true) (huntrusted : ctx.trustedProxy = false) :
    checkScopedProxy ctx = false := by
  unfold checkScopedProxy mergedProxyRequired
  rw [hbase, huntrusted]
  rfl

theorem n06_trusted_proxy_always_passes (ctx : ScopedProxyCtx)
    (htrusted : ctx.trustedProxy = true) :
    checkScopedProxy ctx = true := by
  unfold checkScopedProxy
  rw [htrusted]
  simp

/-! ### N07 (GHSA-724w-jvcm-4c58): Callout `AllowedConnectionTypes` Enforcement -/

theorem n07_callout_conn_types_sound (ctx : CalloutConnTypeCtx) :
    SpecN07_CalloutConnTypes ctx := by
  intro hadm
  refine ⟨hadm, ?_⟩
  intro hne
  unfold calloutConnTypeAdmitted stage2CheckConnType stage1AssignAccountAndPerms effectiveAllowedConnTypes at hadm
  cases h : ctx.templateAllowed with
  | nil => exact False.elim (hne h)
  | cons x rest =>
    rw [h] at hadm
    exact hadm

theorem n07_template_restriction_overrides_empty_base (ct : ConnType) (tmpl : List ConnType)
    (hne : tmpl ≠ []) (hdeny : connTypePermitted tmpl ct = false) :
    calloutConnTypeAdmitted ⟨ct, [], tmpl⟩ = false := by
  unfold calloutConnTypeAdmitted stage2CheckConnType stage1AssignAccountAndPerms effectiveAllowedConnTypes
  cases tmpl with
  | nil => exact False.elim (hne rfl)
  | cons h t => exact hdeny

theorem n07_unrestricted_allows_any_conn_type (ct : ConnType) :
    calloutConnTypeAdmitted ⟨ct, [], []⟩ = true := rfl

/-! ### N08 (GHSA-p29q-ccgc-hcg7): Callout User JWT `Src` CIDR Enforcement -/

theorem n08_callout_src_cidr_sound (srcCidrs : List Cidr4) (clientIp : Option Nat) :
    SpecN08_CalloutSrcCidr srcCidrs clientIp := by
  intro hne hok
  unfold calloutValidateSrc validateSrc at hok
  cases srcCidrs with
  | nil => exact False.elim (hne rfl)
  | cons c rest =>
    cases clientIp with
    | none => contradiction
    | some ip => exact ⟨ip, rfl, hok⟩

theorem n08_missing_ip_rejected_when_src_nonempty (c : Cidr4) (rest : List Cidr4) :
    calloutValidateSrc (c :: rest) none = false := rfl

theorem n08_empty_src_allows_all (clientIp : Option Nat) :
    calloutValidateSrc [] clientIp = true := rfl

theorem n08_invalid_prefix_len_rejected (ip net p : Nat) (hgt : p > 32) :
    ipv4InCidr ip ⟨net, p⟩ = false := by
  unfold ipv4InCidr cidrValid
  have hp0 : (p == 0) = false := by
    cases h : (p == 0) with
    | false => rfl
    | true =>
      have hp : p = 0 := Nat.eq_of_beq_eq_true h
      rw [hp] at hgt
      exact False.elim (Nat.not_lt_zero 32 hgt)
  have hble : Nat.ble p 32 = false := by
    cases hb : Nat.ble p 32 with
    | false => rfl
    | true =>
      have hle : p ≤ 32 := Nat.le_of_ble_eq_true hb
      exact False.elim (Nat.not_le_of_gt hgt hle)
  rw [hp0, hble]
  rfl

theorem n08_slash32_exact_match (ip net : Nat) :
    ipv4InCidr ip ⟨net, 32⟩ = (ip == net) := by
  unfold ipv4InCidr cidrValid
  simp

/-! ### N09 (GHSA-7mrx-vpq7-fhmp): Auth-Callout Subject Deny Reachability via `ConstellationCore.Protocol` -/

private def authDenyInv (s : AuthClientState) : Prop :=
  inAuthCalloutAccount s = true →
  s.pubDeniedReqAuth = true ∧
  (s.isAuthServiceUser = false →
    s.subDeniedReqAuth = true ∧ s.pubDeniedReplyInbox = true ∧ s.subDeniedReplyInbox = true)

private theorem applyDeny_preserves_inAuthAccount (st : AuthClientState) :
    inAuthCalloutAccount (applyDenyAuthCalloutSubjects st) = inAuthCalloutAccount st := by
  cases st with
  | mk ce ag ea svc pr sr pi si =>
    cases ce <;> cases ag <;> cases ea <;> cases svc <;> rfl

private theorem applyDeny_establishes_inv (st : AuthClientState) :
    authDenyInv (applyDenyAuthCalloutSubjects st) := by
  intro hin
  have hin0 : inAuthCalloutAccount st = true := by
    rw [← applyDeny_preserves_inAuthAccount st]
    exact hin
  unfold applyDenyAuthCalloutSubjects
  rw [hin0]
  cases hsvc : st.isAuthServiceUser with
  | true =>
    refine ⟨rfl, ?_⟩
    intro hfalse
    contradiction
  | false =>
    exact ⟨rfl, fun _ => ⟨rfl, rfl, rfl⟩⟩

theorem n09_auth_callout_deny_inv_preserved :
    ConstellationCore.Protocol.InvPreserved authCalloutTransSys authDenyInv := by
  refine ⟨?_, ?_⟩
  · intro s hinit
    rcases hinit with ⟨s0, rfl⟩
    exact applyDeny_establishes_inv s0
  · intro s s' _ hstep
    rcases hstep with ⟨clearToNil, rfl⟩
    exact applyDeny_establishes_inv _

theorem n09_auth_callout_deny_reachable_sound :
    SpecN09_AuthCalloutDenyReachable :=
  ConstellationCore.Protocol.inv_holds_all_reachable
    authCalloutTransSys authDenyInv n09_auth_callout_deny_inv_preserved

theorem n09_programmatic_global_account_default_denied (st : AuthClientState)
    (hempty : st.configuredAccountEmpty = true) (hglob : st.accountIsGlobal = true)
    (hnonSvc : st.isAuthServiceUser = false) :
    let res := applyDenyAuthCalloutSubjects st
    res.pubDeniedReqAuth = true ∧ res.subDeniedReqAuth = true ∧
    res.pubDeniedReplyInbox = true ∧ res.subDeniedReplyInbox = true := by
  have hin : inAuthCalloutAccount st = true := by
    unfold inAuthCalloutAccount
    rw [hempty, hglob]
    simp
  unfold applyDenyAuthCalloutSubjects
  rw [hin, hnonSvc]
  exact ⟨rfl, rfl, rfl, rfl⟩

end NatsCodeCert.Proofs.AuthCalloutProofs
