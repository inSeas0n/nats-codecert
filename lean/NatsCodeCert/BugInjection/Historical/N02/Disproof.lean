import NatsCodeCert.BugInjection.Historical.N02.Witness

namespace NatsCodeCert.BugInjection.Historical.N02

open NatsCodeCert.Spec.OcspListener

theorem n02_buggy_accepts_empty_password :
    authUserPasswordPath_buggy_N02 optsN02 userN02 false false false 0 = true := rfl

theorem n02_disproof_buggy_violates_spec :
    ¬ (∀ (o : ListenerOptions) (u : UserRecord) (tp chp : Bool) (cph : Nat),
      u.hasPassword = false → isNoAuthUser o u.uid = false → canTLSMap o u = true →
      authUserPasswordPath_buggy_N02 o u false tp chp cph = false) := by
  intro hall
  have h := hall optsN02 userN02 false false 0 rfl rfl rfl
  rw [n02_buggy_accepts_empty_password] at h
  contradiction

end NatsCodeCert.BugInjection.Historical.N02
