import NatsCodeCert.BugInjection.Historical.N08.Witness

namespace NatsCodeCert.BugInjection.Historical.N08

open NatsCodeCert.Spec.AuthCallout

theorem n08_buggy_ignores_src_cidr :
    calloutValidateSrc_buggy_N08 cidrsN08 clientIpN08 = true := rfl

theorem n08_disproof_buggy_violates_spec :
    ¬ (∀ (cs : List Cidr4) (ip : Option Nat), cs ≠ [] →
      calloutValidateSrc_buggy_N08 cs ip = true →
      ∃ a, ip = some a ∧ anyCidrContains cs a = true) := by
  intro hall
  rcases hall cidrsN08 clientIpN08 (by decide) n08_buggy_ignores_src_cidr with ⟨a, ha, hmem⟩
  injection ha with heq
  rw [← heq] at hmem
  contradiction

end NatsCodeCert.BugInjection.Historical.N08
