import NatsCodeCert.Spec.SecuritySpec
import NatsCodeCert.BugInjection.Historical.N02.Witness

namespace NatsCodeCert.BugInjection.Historical.N02

open NatsCodeCert.Spec.OcspListener

theorem n02_non_vacuity :
    userN02.hasPassword = false ∧
    isNoAuthUser optsN02 userN02.uid = false ∧
    canTLSMap optsN02 userN02 = true ∧
    authUserPasswordPath optsN02 userN02 false false false 0 = false :=
  ⟨rfl, rfl, rfl, rfl⟩

end NatsCodeCert.BugInjection.Historical.N02
