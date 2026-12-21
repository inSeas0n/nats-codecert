/-
  NatsCodeCert.Proofs.OcspListenerProofs — Disjoint Proofs for Pillar I (N01–N03)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import NatsCodeCert.Spec.OcspListener
import NatsCodeCert.Spec.SecuritySpec

namespace NatsCodeCert.Proofs.OcspListenerProofs

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.SecuritySpec

/-! ### N01 (GHSA-8xmc-886f-g496): MQTT OCSP Peer Config Scope Soundness -/

theorem n01_ocsp_mqtt_scope_sound (sopts : ServerTlsOpts) :
    SpecN01_OcspMqttScope sopts := by
  intro hmqtt
  unfold configureOCSP
  rw [hmqtt]
  cases htop : sopts.topLevelTlsConfig <;>
  cases hws : sopts.wsTlsConfig <;>
  cases hcl : sopts.clusterTlsConfig <;>
  rfl

theorem n01_mqtt_opts_independent_of_toplevel (sopts : ServerTlsOpts) (otherTop : TlsConfigOpts)
    (hmqtt : sopts.mqttTlsConfig = true) :
    findMqttBinding (configureOCSP { sopts with topLevelOpts := otherTop }) = some sopts.mqttOpts := by
  exact n01_ocsp_mqtt_scope_sound { sopts with topLevelOpts := otherTop } hmqtt

theorem n01_mqtt_disabled_no_binding (sopts : ServerTlsOpts) (hmqtt : sopts.mqttTlsConfig = false) :
    findMqttBinding (configureOCSP sopts) = none := by
  unfold configureOCSP
  rw [hmqtt]
  cases htop : sopts.topLevelTlsConfig <;>
  cases hws : sopts.wsTlsConfig <;>
  cases hcl : sopts.clusterTlsConfig <;>
  rfl

/-! ### N02 (GHSA-q57r-qh7g-9wgm): Cross-Listener Cert-Mapped Empty-Password Soundness -/

theorem n02_cert_mapped_empty_pwd_rejected (o : ListenerOptions) (u : UserRecord)
    (trustedProxy clientHasPwd : Bool) (clientPwdHash : Nat) :
    SpecN02_CertMappedNoEmptyPwd o u trustedProxy clientHasPwd clientPwdHash := by
  intro hnoPwd hnotNoAuth hcanMap
  unfold authUserPasswordPath
  cases hpr : u.proxyRequired with
  | true =>
    cases htp : trustedProxy with
    | false => rfl
    | true =>
      simp [hnoPwd, hnotNoAuth, hcanMap]
  | false =>
    simp [hnoPwd, hnotNoAuth, hcanMap]

theorem n02_canTLSMap_standard_listener (o : ListenerOptions) (u : UserRecord)
    (htls : o.tlsMap = true) (hlisten : o.dontListen = false)
    (hallow : connTypePermitted u.allowedConnTypes .standard = true) :
    canTLSMap o u = true := by
  unfold canTLSMap
  simp [htls, hlisten, hallow]

theorem n02_canTLSMap_websocket_listener (o : ListenerOptions) (u : UserRecord)
    (hws : o.wsTlsMap = true) (hport : o.wsPortActive = true)
    (hallow : connTypePermitted u.allowedConnTypes .websocket = true) :
    canTLSMap o u = true := by
  unfold canTLSMap
  simp [hws, hport, hallow]

theorem n02_canTLSMap_mqtt_ws_listener (o : ListenerOptions) (u : UserRecord)
    (hmqtt : o.mqttTlsMap = true) (hport : o.mqttPortActive = true)
    (hwsCert : wsCanMapCerts o = true)
    (hallow : connTypePermitted u.allowedConnTypes .mqttWS = true) :
    canTLSMap o u = true := by
  unfold canTLSMap
  simp [hmqtt, hport, hwsCert, hallow]

theorem n02_canTLSMap_leafnode_no_own_creds (o : ListenerOptions) (u : UserRecord)
    (hleaf : o.leafTlsMap = true) (hport : o.leafPortActive = true)
    (hnoOwn : o.leafHasOwnCreds = false)
    (hallow : connTypePermitted u.allowedConnTypes .leafnode = true) :
    canTLSMap o u = true := by
  unfold canTLSMap
  simp [hleaf, hport, hnoOwn, hallow]

theorem n02_tlsMap_listener_allows_cert_user (o : ListenerOptions) (u : UserRecord)
    (hnoPwd : u.hasPassword = false) (hnoProxy : u.proxyRequired = false) :
    authUserPasswordPath o u true false false 0 = true := by
  unfold authUserPasswordPath comparePasswords
  simp [hnoPwd, hnoProxy]

theorem n02_no_auth_user_still_permitted (o : ListenerOptions) (u : UserRecord)
    (hnoPwd : u.hasPassword = false) (hnoProxy : u.proxyRequired = false)
    (hnoAuth : isNoAuthUser o u.uid = true) :
    authUserPasswordPath o u false false false 0 = true := by
  unfold authUserPasswordPath comparePasswords
  simp [hnoPwd, hnoProxy, hnoAuth]

theorem n02_passworded_user_unaffected (o : ListenerOptions) (u : UserRecord)
    (hhasPwd : u.hasPassword = true) (hnoProxy : u.proxyRequired = false) :
    authUserPasswordPath o u false false true u.passwordHash = true := by
  unfold authUserPasswordPath comparePasswords
  rw [hhasPwd, hnoProxy]
  exact Nat.beq_refl u.passwordHash

/-! ### N03 (GHSA-65q4-982r-rm5c): OCSP Response Serial Binding Soundness -/

theorem n03_ocsp_serial_binding_sound (resp : OcspResp) (leaf : CertInfo) :
    SpecN03_OcspSerialBinding resp leaf := by
  intro hgood
  unfold evalOcspGood parseResponseForCert at hgood
  cases hsig : resp.sigValid with
  | false => simp [hsig] at hgood
  | true =>
    cases hiss : (resp.issuerId == leaf.issuerId) with
    | false => simp [hsig, hiss] at hgood
    | true =>
      cases hser : (resp.respSerial == leaf.serial) with
      | false => simp [hsig, hiss, hser] at hgood
      | true =>
        cases hst : resp.status with
        | good =>
          exact ⟨Nat.eq_of_beq_eq_true hser, Nat.eq_of_beq_eq_true hiss, rfl, rfl⟩
        | revoked => simp [hsig, hiss, hser, hst] at hgood
        | unknown => simp [hsig, hiss, hser, hst] at hgood

theorem n03_mismatched_serial_rejected (resp : OcspResp) (leaf : CertInfo)
    (hne : resp.respSerial ≠ leaf.serial) :
    evalOcspGood resp leaf = false := by
  unfold evalOcspGood parseResponseForCert
  have hbeq : (resp.respSerial == leaf.serial) = false := by
    cases h : (resp.respSerial == leaf.serial) with
    | false => rfl
    | true => exact False.elim (hne (Nat.eq_of_beq_eq_true h))
  simp [hbeq]

theorem n03_revoked_status_rejected (resp : OcspResp) (leaf : CertInfo)
    (hrev : resp.status = .revoked) :
    evalOcspGood resp leaf = false := by
  unfold evalOcspGood
  rw [hrev]
  simp

theorem n03_invalid_delegation_rejected (resp : OcspResp) (leaf : CertInfo)
    (hdel : resp.delegationValid = false) :
    evalOcspGood resp leaf = false := by
  unfold evalOcspGood
  rw [hdel]
  simp

end NatsCodeCert.Proofs.OcspListenerProofs
