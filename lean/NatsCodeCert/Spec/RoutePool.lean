/-
  NatsCodeCert.Spec.RoutePool — Tier-2 Executable Model for Pillar IV (N12)
  Target: nats-io/nats-server v2.15.4 (server/route.go:addRoute)
  Pure-Init Lean 4.37.0 (zero Mathlib, axiom ceiling <= {propext}).
-/

namespace NatsCodeCert.Spec.RoutePool

/-! ### N12 (GHSA-4fpp-8grw-j976): Non-Pooled Cluster Route `RoutePoolIdx` Validation (`server/route.go:2201-2235`) -/

structure RouteAddCtx where
  localRoutesPoolSize : Nat
  localClusterPoolOpt : Int
  infoRoutePoolSize : Int
  infoRoutePoolIdx : Int
  hasAccountName : Bool
  didSolicit : Bool
  deriving DecidableEq, Repr

inductive RouteDecision where
  | accept (poolIdx : Nat) (noPool : Bool)
  | rejectProtoViolation
  deriving DecidableEq, Repr

/-- Pure structural integer predicates (zero `Classical.choice`, zero `Quot.sound`). -/
def intIsZero : Int → Bool
  | Int.ofNat 0 => true
  | Int.ofNat (_ + 1) => false
  | Int.negSucc _ => false

def intIsNeg : Int → Bool
  | Int.ofNat _ => false
  | Int.negSucc _ => true

def intLeZero : Int → Bool
  | Int.ofNat 0 => true
  | Int.ofNat (_ + 1) => false
  | Int.negSucc _ => true

def intGeNat (x : Int) (n : Nat) : Bool :=
  match x with
  | Int.negSucc _ => false
  | Int.ofNat k => Nat.ble n k

/-- Exact Go `effectivePoolSize := max(s.routesPoolSize, info.RoutePoolSize)` (`server/route.go:2196`). -/
def effectivePoolSize (ctx : RouteAddCtx) : Nat :=
  match ctx.infoRoutePoolSize with
  | Int.ofNat k => max ctx.localRoutesPoolSize k
  | Int.negSucc _ => ctx.localRoutesPoolSize

/-- Exact v2.15.4 `Server.addRoute` pool index validation (`server/route.go:2201-2235`). -/
def addRouteValidate (ctx : RouteAddCtx) : RouteDecision :=
  if intLeZero ctx.infoRoutePoolSize || intIsNeg ctx.localClusterPoolOpt then
    if ctx.hasAccountName then
      .rejectProtoViolation
    else if !intIsZero ctx.infoRoutePoolIdx then
      .rejectProtoViolation
    else
      .accept 0 true
  else if ctx.didSolicit then
    if !intIsZero ctx.infoRoutePoolIdx then
      .rejectProtoViolation
    else
      .accept 0 false
  else if intIsNeg ctx.infoRoutePoolIdx || intGeNat ctx.infoRoutePoolIdx (effectivePoolSize ctx) then
    .rejectProtoViolation
  else
    .accept ctx.infoRoutePoolIdx.toNat false

inductive BuggyRouteDecision where
  | acceptRaw (rawIdx : Int) (noPool : Bool)
  | rejectProtoViolation
  deriving DecidableEq, Repr

/-- Pre-fix N12 buggy `addRoute` (missing `else if info.RoutePoolIdx != 0` in non-pooled branch). -/
def addRouteValidate_buggy_N12 (ctx : RouteAddCtx) : BuggyRouteDecision :=
  if intLeZero ctx.infoRoutePoolSize || intIsNeg ctx.localClusterPoolOpt then
    if ctx.hasAccountName then
      .rejectProtoViolation
    else
      .acceptRaw ctx.infoRoutePoolIdx true
  else if ctx.didSolicit then
    if !intIsZero ctx.infoRoutePoolIdx then
      .rejectProtoViolation
    else
      .acceptRaw 0 false
  else if intIsNeg ctx.infoRoutePoolIdx || intGeNat ctx.infoRoutePoolIdx (effectivePoolSize ctx) then
    .rejectProtoViolation
  else
    .acceptRaw ctx.infoRoutePoolIdx false

/-- Safe slice indexing predicate for `conns = make([]*client, effectivePoolSize)` (`server/route.go:2296`). -/
def rawIdxInBounds (ctx : RouteAddCtx) (rawIdx : Int) : Prop :=
  (0 : Int) ≤ rawIdx ∧ rawIdx < (effectivePoolSize ctx : Int)

end NatsCodeCert.Spec.RoutePool
