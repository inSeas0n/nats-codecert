import NatsCodeCert.Spec.OcspListener

namespace NatsCodeCert.BugInjection.Historical.N01

open NatsCodeCert.Spec.OcspListener

/-- Concrete witness for N01 (`GHSA-8xmc-886f-g496`, commit `74a69e666fca`):
    MQTT listener has `ocsp_peer` enabled (`configId = 42`), while top-level TLS disables it (`configId = 1`). -/
def witnessN01 : ServerTlsOpts :=
  { topLevelTlsConfig := true
    topLevelOpts := { ocspPeerEnabled := false, ocspMode := 0, configId := 1 }
    wsTlsConfig := false
    wsOpts := { ocspPeerEnabled := false, ocspMode := 0, configId := 2 }
    mqttTlsConfig := true
    mqttOpts := { ocspPeerEnabled := true, ocspMode := 2, configId := 42 }
    clusterTlsConfig := false
    clusterOpts := { ocspPeerEnabled := false, ocspMode := 0, configId := 3 } }

end NatsCodeCert.BugInjection.Historical.N01
