/-
  NatsCodeCert.Proofs.LeafnodeIsolationProofs — Disjoint Proofs for Pillar III (N10–N11)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import NatsCodeCert.Spec.LeafnodeIsolation
import NatsCodeCert.Spec.SecuritySpec

namespace NatsCodeCert.Proofs.LeafnodeIsolationProofs

open NatsCodeCert.Spec.LeafnodeIsolation
open NatsCodeCert.Spec.SecuritySpec

/-! ### N10 (GHSA-p849-62j6-rhc5): Hub Leafnode Deep-Clone Isolation via `ConstellationCore.Protocol` -/

private def hubCloneInv (userSub userPub : SubjectPermCell) (h : HubLeafHeap) : Prop :=
  h.userSubCell = userSub ∧
  h.userPubCell = userPub ∧
  h.hubImportCellId ≠ h.userSubCell.cellId ∧
  h.hubExportCellId ≠ h.userPubCell.cellId

private theorem initHubLeafPerms_non_aliasing (userSub userPub : SubjectPermCell) :
    hubCloneInv userSub userPub (initHubLeafPerms userSub userPub) := by
  unfold hubCloneInv initHubLeafPerms
  dsimp only
  refine ⟨rfl, rfl, ?_, ?_⟩
  · exact Nat.ne_of_gt (Nat.lt_succ_of_le (Nat.le_max_left userSub.cellId userPub.cellId))
  · exact Nat.ne_of_gt (Nat.lt_succ_of_le (Nat.le_succ_of_le (Nat.le_max_right userSub.cellId userPub.cellId)))

private theorem appendHubDeny_preserves_inv (userSub userPub : SubjectPermCell)
    (h : HubLeafHeap) (di de : Nat) (hinv : hubCloneInv userSub userPub h) :
    hubCloneInv userSub userPub (appendHubDeny h di de) := by
  rcases hinv with ⟨hsub, hpub, hneSub, hnePub⟩
  have hbSub : (h.hubImportCellId == h.userSubCell.cellId) = false := by
    cases hb : (h.hubImportCellId == h.userSubCell.cellId) with
    | false => rfl
    | true => exact False.elim (hneSub (Nat.eq_of_beq_eq_true hb))
  have hbPub : (h.hubExportCellId == h.userPubCell.cellId) = false := by
    cases hb : (h.hubExportCellId == h.userPubCell.cellId) with
    | false => rfl
    | true => exact False.elim (hnePub (Nat.eq_of_beq_eq_true hb))
  unfold appendHubDeny hubCloneInv
  rw [hbSub, hbPub]
  dsimp only [Bool.false_eq_true, ite_false]
  exact ⟨hsub, hpub, hneSub, hnePub⟩

theorem n10_hub_leaf_clone_inv_preserved (userSub userPub : SubjectPermCell) :
    ConstellationCore.Protocol.InvPreserved (hubLeafTransSys userSub userPub)
      (hubCloneInv userSub userPub) := by
  refine ⟨?_, ?_⟩
  · intro h hinit
    rw [hinit]
    exact initHubLeafPerms_non_aliasing userSub userPub
  · intro h h' hinv hstep
    rcases hstep with ⟨di, de, rfl⟩
    exact appendHubDeny_preserves_inv userSub userPub h di de hinv

theorem n10_hub_leaf_clone_isolation_sound (userSub userPub : SubjectPermCell) :
    SpecN10_HubLeafCloneIsolation userSub userPub := by
  intro h hr
  have hinv := ConstellationCore.Protocol.inv_holds_all_reachable
    (hubLeafTransSys userSub userPub) (hubCloneInv userSub userPub)
    (n10_hub_leaf_clone_inv_preserved userSub userPub) h hr
  exact ⟨hinv.1, hinv.2.1⟩

/-! ### N11 (GHSA-fwrx-9r9q-h7p4): Inbound Leafnode `$JS.ACK.` Exemption Removal -/

theorem n11_leaf_js_ack_no_exemption_sound (ctx : LeafMsgCtx) :
    SpecN11_LeafJsAckNoExemption ctx := by
  intro hcls hhub hsend hresp
  unfold leafMsgAllowed
  rw [hcls, hhub, hsend, hresp]
  rfl

theorem n11_service_reply_still_exempt (ctx : LeafMsgCtx)
    (hcls : ctx.subjectClass = .serviceReply) :
    leafMsgAllowed ctx = true := by
  unfold leafMsgAllowed
  rw [hcls]

theorem n11_js_ack_allowed_when_send_explicitly_permitted (ctx : LeafMsgCtx)
    (hcls : ctx.subjectClass = .jsAck) (hhub : ctx.isSpoke = false)
    (hsend : ctx.sendAllowed = true) :
    leafMsgAllowed ctx = true := by
  unfold leafMsgAllowed
  rw [hcls, hhub, hsend]
  rfl

theorem n11_spoke_gateway_routed_still_allowed (ctx : LeafMsgCtx)
    (hcls : ctx.subjectClass = .jsAck) (hspoke : ctx.isSpoke = true)
    (hgw : ctx.isGatewayRouted = true) :
    leafMsgAllowed ctx = true := by
  unfold leafMsgAllowed
  rw [hcls, hspoke, hgw]
  rfl

end NatsCodeCert.Proofs.LeafnodeIsolationProofs
