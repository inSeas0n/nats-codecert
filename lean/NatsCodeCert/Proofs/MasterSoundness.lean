/-
  NatsCodeCert.Proofs.MasterSoundness — Unified 12-Advisory Soundness Theorem (N01–N12)
  Target: nats-io/nats-server v2.15.4
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import NatsCodeCert.Spec.SecuritySpec
import NatsCodeCert.Proofs.OcspListenerProofs
import NatsCodeCert.Proofs.AuthCalloutProofs
import NatsCodeCert.Proofs.LeafnodeIsolationProofs
import NatsCodeCert.Proofs.RoutePoolProofs

namespace NatsCodeCert.Proofs.MasterSoundness

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.AuthCallout
open NatsCodeCert.Spec.LeafnodeIsolation
open NatsCodeCert.Spec.RoutePool
open NatsCodeCert.Spec.SecuritySpec
open NatsCodeCert.Proofs.OcspListenerProofs
open NatsCodeCert.Proofs.AuthCalloutProofs
open NatsCodeCert.Proofs.LeafnodeIsolationProofs
open NatsCodeCert.Proofs.RoutePoolProofs

/-- Master 4-Pillar, 12-Advisory Soundness Certificate for `nats-io/nats-server v2.15.4`. -/
theorem nats_server_v2_15_4_master_soundness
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
  ⟨ n01_ocsp_mqtt_scope_sound sopts
  , n02_cert_mapped_empty_pwd_rejected o u tp chp cph
  , n03_ocsp_serial_binding_sound resp leaf
  , n04_ping_first_callout_sound pctx
  , n05_auth_users_identity_bound_sound bctx
  , n06_scoped_proxy_required_sound sctx
  , n07_callout_conn_types_sound cctx
  , n08_callout_src_cidr_sound srcCidrs clientIp
  , n09_auth_callout_deny_reachable_sound
  , n10_hub_leaf_clone_isolation_sound userSub userPub
  , n11_leaf_js_ack_no_exemption_sound lctx
  , n12_route_pool_safe_sound rctx ⟩

end NatsCodeCert.Proofs.MasterSoundness
