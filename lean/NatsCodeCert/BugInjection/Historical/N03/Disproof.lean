import NatsCodeCert.BugInjection.Historical.N03.Witness

namespace NatsCodeCert.BugInjection.Historical.N03

open NatsCodeCert.Spec.OcspListener

theorem n03_buggy_accepts_mismatched_serial :
    evalOcspGood_buggy_N03 respN03 leafN03 = true := rfl

theorem n03_disproof_buggy_violates_spec :
    ¬ (∀ (resp : OcspResp) (leaf : CertInfo),
      evalOcspGood_buggy_N03 resp leaf = true → resp.respSerial = leaf.serial) := by
  intro hall
  have h := hall respN03 leafN03 n03_buggy_accepts_mismatched_serial
  exact (by decide : respN03.respSerial ≠ leafN03.serial) h

end NatsCodeCert.BugInjection.Historical.N03
