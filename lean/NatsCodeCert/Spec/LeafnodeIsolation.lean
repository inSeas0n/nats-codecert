/-
  NatsCodeCert.Spec.LeafnodeIsolation — Tier-2 Executable Model for Pillar III (N10–N11)
  Target: nats-io/nats-server v2.15.4 (server/client.go:setPermissions, server/leafnode.go:leafMsgAllowed)
  Pure-Init Lean 4.37.0 (zero Mathlib, axiom ceiling <= {propext}).
-/
import Vendor.ConstellationCoreSingle

namespace NatsCodeCert.Spec.LeafnodeIsolation

/-! ### N10 (GHSA-p849-62j6-rhc5): Hub Leafnode `setPermissions` Deep-Clone Isolation (`server/client.go:1258`) -/

structure SubjectPermCell where
  cellId : Nat
  allow : List Nat
  deny : List Nat
  deriving DecidableEq, Repr

structure HubLeafHeap where
  userSubCell : SubjectPermCell
  userPubCell : SubjectPermCell
  hubImportCellId : Nat
  hubExportCellId : Nat
  hubImportDeny : List Nat
  hubExportDeny : List Nat
  deriving DecidableEq, Repr

/-- Exact v2.15.4 hub leafnode `setPermissions` cloning `perms.Subscribe.clone()` and `perms.Publish.clone()`. -/
def initHubLeafPerms (userSub userPub : SubjectPermCell) : HubLeafHeap :=
  let freshSubId := max userSub.cellId userPub.cellId + 1
  let freshPubId := max userSub.cellId userPub.cellId + 2
  { userSubCell := userSub
    userPubCell := userPub
    hubImportCellId := freshSubId
    hubExportCellId := freshPubId
    hubImportDeny := userSub.deny
    hubExportDeny := userPub.deny }

/-- Pre-fix N10 buggy `setPermissions` aliasing `c.opts.Import = perms.Subscribe` & `c.opts.Export = perms.Publish`. -/
def initHubLeafPerms_buggy_N10 (userSub userPub : SubjectPermCell) : HubLeafHeap :=
  { userSubCell := userSub
    userPubCell := userPub
    hubImportCellId := userSub.cellId
    hubExportCellId := userPub.cellId
    hubImportDeny := userSub.deny
    hubExportDeny := userPub.deny }

/-- Heap-aliasing mutation model: mutating hub `Import`/`Export` corrupts user cells iff pointers alias. -/
def appendHubDeny (h : HubLeafHeap) (denyImport denyExport : Nat) : HubLeafHeap :=
  let nextSub :=
    if h.hubImportCellId == h.userSubCell.cellId then
      { h.userSubCell with deny := denyImport :: h.userSubCell.deny }
    else
      h.userSubCell
  let nextPub :=
    if h.hubExportCellId == h.userPubCell.cellId then
      { h.userPubCell with deny := denyExport :: h.userPubCell.deny }
    else
      h.userPubCell
  { h with
    userSubCell := nextSub
    userPubCell := nextPub
    hubImportDeny := denyImport :: h.hubImportDeny
    hubExportDeny := denyExport :: h.hubExportDeny }

/-- Transition system modeling arbitrary sequences of hub leafnode permission mutations. -/
def hubLeafTransSys (userSub userPub : SubjectPermCell) :
    ConstellationCore.Protocol.TransSys HubLeafHeap where
  init h := h = initHubLeafPerms userSub userPub
  step h h' := ∃ di de : Nat, h' = appendHubDeny h di de

/-! ### N11 (GHSA-fwrx-9r9q-h7p4): Inbound Leafnode `$JS.ACK.` Exemption Removal (`server/leafnode.go:3618`) -/

inductive LeafSubjectClass where
  | serviceReply
  | jsAck
  | regular
  deriving DecidableEq, Repr

structure LeafMsgCtx where
  subjectClass : LeafSubjectClass
  isSpoke : Bool
  isGatewayRouted : Bool
  receiveAllowed : Bool
  sendAllowed : Bool
  responseTracked : Bool
  deriving DecidableEq, Repr

/-- Exact v2.15.4 `client.leafMsgAllowed()` (`server/leafnode.go:3606-3636`): only `_R_` service replies exempt. -/
def leafMsgAllowed (ctx : LeafMsgCtx) : Bool :=
  match ctx.subjectClass with
  | .serviceReply => true
  | .jsAck =>
    if ctx.isSpoke then
      ctx.isGatewayRouted || ctx.receiveAllowed || ctx.responseTracked
    else
      ctx.sendAllowed || ctx.responseTracked
  | .regular =>
    if ctx.isSpoke then
      ctx.isGatewayRouted || ctx.receiveAllowed || ctx.responseTracked
    else
      ctx.sendAllowed || ctx.responseTracked

/-- Pre-fix N11 buggy `leafMsgAllowed()` (unconditionally exempted `$JS.ACK.` subjects). -/
def leafMsgAllowed_buggy_N11 (ctx : LeafMsgCtx) : Bool :=
  match ctx.subjectClass with
  | .serviceReply => true
  | .jsAck => true
  | .regular =>
    if ctx.isSpoke then
      ctx.isGatewayRouted || ctx.receiveAllowed || ctx.responseTracked
    else
      ctx.sendAllowed || ctx.responseTracked

end NatsCodeCert.Spec.LeafnodeIsolation
