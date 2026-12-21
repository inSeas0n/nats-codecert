/-
  EmitGoldenVectors.lean — Pure-Init Lean 4.37.0 Golden Vector Emitter (144 vectors: N01–N12 × 12)
  Every expected verdict is computed directly by evaluating the verified Tier-2 Lean models.
-/
import NatsCodeCert

open NatsCodeCert.Spec.OcspListener
open NatsCodeCert.Spec.AuthCallout
open NatsCodeCert.Spec.LeafnodeIsolation
open NatsCodeCert.Spec.RoutePool

private def jBool (b : Bool) : String :=
  if b then "true" else "false"

private def jStr (s : String) : String :=
  "\"" ++ s ++ "\""

private def jStrList (xs : List String) : String :=
  "[" ++ String.intercalate ", " (xs.map jStr) ++ "]"

private def connTypeStr : ConnType → String
  | .standard => "STANDARD"
  | .websocket => "WEBSOCKET"
  | .mqtt => "MQTT"
  | .mqttWS => "MQTT_WS"
  | .leafnode => "LEAFNODE"
  | .leafnodeWS => "LEAFNODE_WS"
  | .inProcess => "IN_PROCESS"

private def ocspStatusStr : OcspCertStatus → String
  | .good => "good"
  | .revoked => "revoked"
  | .unknown => "unknown"

private def ipv4Nat (a b c d : Nat) : Nat :=
  a * 16777216 + b * 65536 + c * 256 + d

private def ipv4Str (ip : Nat) : String :=
  let a := ip / 16777216
  let b := (ip / 65536) % 256
  let c := (ip / 256) % 256
  let d := ip % 256
  s!"{a}.{b}.{c}.{d}"

private def cidrStr (c : Cidr4) : String :=
  s!"{ipv4Str c.netAddr}/{c.prefixLen}"

private def mkRow (id adv ghsa pillar : String) (expected : Bool) (paramsJson : String) : String :=
  let cat := if expected then "accept" else "reject"
  "    {" ++
    s!"\"id\": {jStr id}, " ++
    s!"\"advisory\": {jStr adv}, " ++
    s!"\"ghsa\": {jStr ghsa}, " ++
    s!"\"pillar\": {jStr pillar}, " ++
    s!"\"category\": {jStr cat}, " ++
    s!"\"expected\": {jBool expected}, " ++
    s!"\"params\": {paramsJson}" ++
  "}"

private def n01Rows : List String :=
  let cases : List (String × ServerTlsOpts) :=
    [ ("N01-01", ⟨true, ⟨false, 0, 1⟩, false, ⟨false, 0, 2⟩, true, ⟨true, 2, 42⟩, false, ⟨false, 0, 3⟩⟩)
    , ("N01-02", ⟨false, ⟨false, 0, 1⟩, false, ⟨false, 0, 2⟩, true, ⟨true, 1, 43⟩, false, ⟨false, 0, 3⟩⟩)
    , ("N01-03", ⟨true, ⟨true, 1, 10⟩, true, ⟨false, 0, 2⟩, true, ⟨true, 2, 44⟩, false, ⟨false, 0, 3⟩⟩)
    , ("N01-04", ⟨true, ⟨false, 0, 1⟩, true, ⟨true, 2, 20⟩, true, ⟨true, 2, 45⟩, true, ⟨false, 0, 3⟩⟩)
    , ("N01-05", ⟨false, ⟨true, 2, 11⟩, false, ⟨false, 0, 2⟩, true, ⟨true, 1, 46⟩, true, ⟨true, 1, 30⟩⟩)
    , ("N01-06", ⟨true, ⟨false, 0, 12⟩, false, ⟨false, 0, 2⟩, true, ⟨true, 2, 47⟩, true, ⟨false, 0, 31⟩⟩)
    , ("N01-07", ⟨true, ⟨true, 2, 13⟩, false, ⟨false, 0, 2⟩, true, ⟨false, 0, 48⟩, false, ⟨false, 0, 3⟩⟩)
    , ("N01-08", ⟨true, ⟨true, 1, 14⟩, true, ⟨true, 2, 21⟩, true, ⟨false, 0, 49⟩, false, ⟨false, 0, 3⟩⟩)
    , ("N01-09", ⟨false, ⟨true, 2, 15⟩, false, ⟨false, 0, 2⟩, true, ⟨false, 0, 50⟩, true, ⟨true, 2, 32⟩⟩)
    , ("N01-10", ⟨true, ⟨true, 2, 16⟩, false, ⟨false, 0, 2⟩, false, ⟨true, 2, 51⟩, false, ⟨false, 0, 3⟩⟩)
    , ("N01-11", ⟨true, ⟨false, 0, 17⟩, true, ⟨true, 1, 22⟩, false, ⟨false, 0, 52⟩, true, ⟨true, 1, 33⟩⟩)
    , ("N01-12", ⟨false, ⟨false, 0, 18⟩, false, ⟨false, 0, 2⟩, false, ⟨true, 2, 53⟩, false, ⟨false, 0, 3⟩⟩)
    ]
  cases.map fun (id, s) =>
    let expected := match findMqttBinding (configureOCSP s) with
      | some o => o.ocspPeerEnabled
      | none => false
    let params := "{" ++
      s!"\"top_tls\": {jBool s.topLevelTlsConfig}, " ++
      s!"\"top_ocsp_peer\": {jBool s.topLevelOpts.ocspPeerEnabled}, " ++
      s!"\"ws_tls\": {jBool s.wsTlsConfig}, " ++
      s!"\"ws_ocsp_peer\": {jBool s.wsOpts.ocspPeerEnabled}, " ++
      s!"\"mqtt_tls\": {jBool s.mqttTlsConfig}, " ++
      s!"\"mqtt_ocsp_peer\": {jBool s.mqttOpts.ocspPeerEnabled}, " ++
      s!"\"cluster_tls\": {jBool s.clusterTlsConfig}, " ++
      s!"\"cluster_ocsp_peer\": {jBool s.clusterOpts.ocspPeerEnabled}" ++ "}"
    mkRow id "N01" "GHSA-8xmc-886f-g496" "ocsp_tls" expected params

private def n02Rows : List String :=
  let baseO : ListenerOptions :=
    ⟨false, false, false, false, false, false, false, false, false, false, false, none⟩
  let cases : List (String × ListenerOptions × UserRecord × Bool × Bool × Bool × Nat) :=
    [ ("N02-01", { baseO with tlsMap := true }, ⟨1, false, 0, false, []⟩, true, false, false, 0)
    , ("N02-02", { baseO with tlsMap := true, noAuthUser := some 2 }, ⟨2, false, 0, false, []⟩, false, false, false, 0)
    , ("N02-03", { baseO with tlsMap := true }, ⟨3, true, 1234, false, []⟩, false, false, true, 1234)
    , ("N02-04", { baseO with tlsMap := true, dontListen := true }, ⟨4, false, 0, false, []⟩, false, false, false, 0)
    , ("N02-05", { baseO with leafTlsMap := true, leafPortActive := true, leafHasOwnCreds := true }, ⟨5, false, 0, false, []⟩, false, false, false, 0)
    , ("N02-06", { baseO with tlsMap := true }, ⟨6, false, 0, true, []⟩, true, true, false, 0)
    , ("N02-07", { baseO with tlsMap := true }, ⟨7, false, 0, false, []⟩, false, false, false, 0)
    , ("N02-08", { baseO with wsTlsMap := true, wsPortActive := true }, ⟨8, false, 0, false, [.standard, .websocket]⟩, false, false, false, 0)
    , ("N02-09", { baseO with mqttTlsMap := true, mqttPortActive := true }, ⟨9, false, 0, false, [.standard, .mqtt]⟩, false, false, false, 0)
    , ("N02-10", { baseO with mqttTlsMap := true, mqttPortActive := true, wsPortActive := true, wsTlsConfig := true, wsRequestClientCert := true }, ⟨10, false, 0, false, [.standard, .mqttWS]⟩, false, false, false, 0)
    , ("N02-11", { baseO with leafTlsMap := true, leafPortActive := true, leafHasOwnCreds := false }, ⟨11, false, 0, false, [.standard, .leafnode]⟩, false, false, false, 0)
    , ("N02-12", { baseO with tlsMap := true }, ⟨12, true, 1234, false, []⟩, false, false, true, 9999)
    ]
  cases.map fun (id, o, u, connTlsMap, tp, chp, cph) =>
    let expected := authUserPasswordPath o u connTlsMap tp chp cph
    let params := "{" ++
      s!"\"tls_map\": {jBool o.tlsMap}, \"dont_listen\": {jBool o.dontListen}, " ++
      s!"\"ws_tls_map\": {jBool o.wsTlsMap}, \"ws_port_active\": {jBool o.wsPortActive}, " ++
      s!"\"ws_tls_config\": {jBool o.wsTlsConfig}, \"ws_request_client_cert\": {jBool o.wsRequestClientCert}, " ++
      s!"\"mqtt_tls_map\": {jBool o.mqttTlsMap}, \"mqtt_port_active\": {jBool o.mqttPortActive}, " ++
      s!"\"leaf_tls_map\": {jBool o.leafTlsMap}, \"leaf_port_active\": {jBool o.leafPortActive}, " ++
      s!"\"leaf_has_own_creds\": {jBool o.leafHasOwnCreds}, " ++
      s!"\"is_no_auth_user\": {jBool (isNoAuthUser o u.uid)}, " ++
      s!"\"user_has_password\": {jBool u.hasPassword}, \"user_pwd_hash\": {u.passwordHash}, " ++
      s!"\"user_proxy_required\": {jBool u.proxyRequired}, " ++
      s!"\"allowed_conn_types\": {jStrList (u.allowedConnTypes.map connTypeStr)}, " ++
      s!"\"conn_tls_map\": {jBool connTlsMap}, \"trusted_proxy\": {jBool tp}, " ++
      s!"\"client_has_password\": {jBool chp}, \"client_pwd_hash\": {cph}" ++ "}"
    mkRow id "N02" "GHSA-q57r-qh7g-9wgm" "ocsp_tls" expected params

private def n03Rows : List String :=
  let cases : List (String × OcspResp × CertInfo) :=
    [ ("N03-01", ⟨1001, 1, true, true, true, .good⟩, ⟨1001, 1, 1⟩)
    , ("N03-02", ⟨1002, 1, true, true, true, .good⟩, ⟨1002, 1, 2⟩)
    , ("N03-03", ⟨5555, 2, true, true, true, .good⟩, ⟨5555, 2, 3⟩)
    , ("N03-04", ⟨9001, 1, true, true, true, .good⟩, ⟨9001, 1, 4⟩)
    , ("N03-05", ⟨9002, 2, true, true, true, .good⟩, ⟨9002, 2, 5⟩)
    , ("N03-06", ⟨424242, 1, true, true, true, .good⟩, ⟨424242, 1, 6⟩)
    , ("N03-07", ⟨2002, 1, true, true, true, .good⟩, ⟨1001, 1, 7⟩)
    , ("N03-08", ⟨1001, 2, true, true, true, .good⟩, ⟨1001, 1, 8⟩)
    , ("N03-09", ⟨1001, 1, true, true, true, .revoked⟩, ⟨1001, 1, 9⟩)
    , ("N03-10", ⟨1001, 1, true, true, true, .unknown⟩, ⟨1001, 1, 10⟩)
    , ("N03-11", ⟨1001, 1, false, true, true, .good⟩, ⟨1001, 1, 11⟩)
    , ("N03-12", ⟨1001, 1, true, true, false, .good⟩, ⟨1001, 1, 12⟩)
    ]
  cases.map fun (id, resp, leaf) =>
    let expected := evalOcspGood resp leaf
    let params := "{" ++
      s!"\"leaf_serial\": {leaf.serial}, \"resp_serial\": {resp.respSerial}, " ++
      s!"\"leaf_issuer\": {leaf.issuerId}, \"resp_issuer\": {resp.issuerId}, " ++
      s!"\"sig_valid\": {jBool resp.sigValid}, \"delegation_valid\": {jBool resp.delegationValid}, " ++
      s!"\"current\": {jBool resp.current}, \"status\": {jStr (ocspStatusStr resp.status)}" ++ "}"
    mkRow id "N03" "GHSA-65q4-982r-rm5c" "ocsp_tls" expected params

private def n04Rows : List String :=
  -- 12 distinct (ctx, listener_tag, allow_standard_only) configurations: 6 accept + 6 reject
  let cases : List (String × PingFirstCtx × String × Bool) :=
    [ ("N04-01", ⟨true, false, true, false, false⟩, "standard", false)
    , ("N04-02", ⟨true, false, true, false, true⟩, "standard_explicit", true)
    , ("N04-03", ⟨true, false, true, true, true⟩, "callout_global", false)
    , ("N04-04", ⟨true, false, true, true, true⟩, "callout_explicit", true)
    , ("N04-05", ⟨true, false, true, false, false⟩, "multi_user", true)
    , ("N04-06", ⟨true, false, true, true, true⟩, "callout_multi", false)
    , ("N04-07", ⟨true, false, true, true, false⟩, "callout_reject", false)
    , ("N04-08", ⟨false, false, true, false, true⟩, "no_user", false)
    , ("N04-09", ⟨true, true, true, false, true⟩, "proxy_req", false)
    , ("N04-10", ⟨true, false, false, false, true⟩, "conn_denied", false)
    , ("N04-11", ⟨true, true, true, true, true⟩, "callout_proxy_req", false)
    , ("N04-12", ⟨false, false, true, true, false⟩, "callout_no_user", false)
    ]
  cases.map fun (id, ctx, variant, allowStdExplicit) =>
    let res := handlePingFirstNoAuth ctx
    let params := "{" ++
      s!"\"variant\": {jStr variant}, " ++
      s!"\"allow_standard_explicit\": {jBool allowStdExplicit}, " ++
      s!"\"no_auth_user_exists\": {jBool ctx.noAuthUserExists}, " ++
      s!"\"proxy_required\": {jBool ctx.proxyRequired}, " ++
      s!"\"conn_type_allowed\": {jBool ctx.connTypeAllowed}, " ++
      s!"\"has_auth_callout\": {jBool ctx.hasAuthCallout}, " ++
      s!"\"callout_authorized\": {jBool ctx.calloutAuthorized}" ++ "}"
    mkRow id "N04" "GHSA-g9p6-654w-mr9v" "auth_callout" res.authorized params

private def credKindStr : AuthenticatedCred → String
  | .jwtSub _ => "jwt_sub"
  | .nkeyId _ => "nkey"
  | .userName _ => "user"
  | .singleUser _ => "single_user"
  | .unauthenticated => "unauthenticated"

private def credIdNat : AuthenticatedCred → Nat
  | .jwtSub n => n
  | .nkeyId n => n
  | .userName n => n
  | .singleUser n => n
  | .unauthenticated => 0

private def n05Rows : List String :=
  let cases : List (String × CalloutBypassCtx) :=
    [ ("N05-01", ⟨none, .jwtSub 99, false, [99]⟩)
    , ("N05-02", ⟨some 500, .jwtSub 99, false, [99, 100]⟩)
    , ("N05-03", ⟨none, .nkeyId 42, false, [42]⟩)
    , ("N05-04", ⟨some 999, .userName 77, false, [77]⟩)
    , ("N05-05", ⟨some 88, .singleUser 88, false, [88]⟩)
    , ("N05-06", ⟨none, .jwtSub 100, true, [99, 100]⟩)
    , ("N05-07", ⟨some 99, .jwtSub 500, false, [99]⟩)
    , ("N05-08", ⟨some 42, .nkeyId 501, false, [42]⟩)
    , ("N05-09", ⟨some 77, .userName 502, false, [77]⟩)
    , ("N05-10", ⟨some 88, .singleUser 88, true, [88]⟩)
    , ("N05-11", ⟨some 99, .unauthenticated, false, [99]⟩)
    , ("N05-12", ⟨some 99, .jwtSub 99, false, []⟩)
    ]
  cases.map fun (id, ctx) =>
    let expected := shouldSkipAuthCallout ctx
    let rawStr := match ctx.rawClientSuppliedUser with | some r => s!"{r}" | none => "0"
    let params := "{" ++
      s!"\"raw_client_user\": {rawStr}, " ++
      s!"\"cred_kind\": {jStr (credKindStr ctx.cred)}, " ++
      s!"\"cred_id\": {credIdNat ctx.cred}, " ++
      s!"\"has_token\": {jBool ctx.hasToken}, " ++
      s!"\"auth_users\": [" ++ String.intercalate ", " (ctx.authUsers.map toString) ++ "]}"
    mkRow id "N05" "GHSA-vqv6-8g5v-c9c4" "auth_callout" expected params

private def n06Rows : List String :=
  let cases : List (String × ScopedProxyCtx) :=
    [ ("N06-01", ⟨false, false, false, false⟩)
    , ("N06-02", ⟨false, false, true, false⟩)
    , ("N06-03", ⟨false, true, true, false⟩)
    , ("N06-04", ⟨true, true, true, false⟩)
    , ("N06-05", ⟨false, true, true, true⟩)
    , ("N06-06", ⟨false, false, false, true⟩)
    , ("N06-07", ⟨false, true, false, false⟩)
    , ("N06-08", ⟨true, false, false, false⟩)
    , ("N06-09", ⟨true, true, false, false⟩)
    , ("N06-10", ⟨false, true, false, true⟩)
    , ("N06-11", ⟨true, false, false, true⟩)
    , ("N06-12", ⟨true, true, false, true⟩)
    ]
  cases.map fun (id, ctx) =>
    let expected := checkScopedProxy ctx
    let params := "{" ++
      s!"\"base_proxy_required\": {jBool ctx.baseProxyRequired}, " ++
      s!"\"template_proxy_required\": {jBool ctx.templateProxyRequired}, " ++
      s!"\"trusted_proxy\": {jBool ctx.trustedProxy}, " ++
      s!"\"is_callout_path\": {jBool ctx.isCalloutPath}" ++ "}"
    mkRow id "N06" "GHSA-2wxw-wgx7-4ffx" "auth_callout" expected params

private def n07Rows : List String :=
  let cases : List (String × CalloutConnTypeCtx) :=
    [ ("N07-01", ⟨.standard, [], []⟩)
    , ("N07-02", ⟨.standard, [.standard], []⟩)
    , ("N07-03", ⟨.websocket, [], [.websocket]⟩)
    , ("N07-04", ⟨.mqtt, [.standard], [.mqtt, .mqttWS]⟩)
    , ("N07-05", ⟨.leafnode, [.leafnode], []⟩)
    , ("N07-06", ⟨.leafnodeWS, [], [.leafnode, .leafnodeWS]⟩)
    , ("N07-07", ⟨.standard, [], [.websocket]⟩)
    , ("N07-08", ⟨.standard, [.websocket], []⟩)
    , ("N07-09", ⟨.websocket, [], [.standard]⟩)
    , ("N07-10", ⟨.mqtt, [], [.standard, .websocket]⟩)
    , ("N07-11", ⟨.leafnode, [.leafnode], [.standard]⟩)
    , ("N07-12", ⟨.mqttWS, [.mqtt], [.mqtt]⟩)
    ]
  cases.map fun (id, ctx) =>
    let expected := calloutConnTypeAdmitted ctx
    let params := "{" ++
      s!"\"client_conn_type\": {jStr (connTypeStr ctx.clientConnType)}, " ++
      s!"\"base_allowed\": {jStrList (ctx.baseAllowed.map connTypeStr)}, " ++
      s!"\"template_allowed\": {jStrList (ctx.templateAllowed.map connTypeStr)}" ++ "}"
    mkRow id "N07" "GHSA-724w-jvcm-4c58" "auth_callout" expected params

private def n08Rows : List String :=
  let ipLoop := ipv4Nat 127 0 0 1
  let ip10a := ipv4Nat 10 1 2 3
  let ip10b := ipv4Nat 10 255 255 254
  let ip192 := ipv4Nat 192 168 1 42
  let ip172 := ipv4Nat 172 16 5 9
  let c10 : Cidr4 := ⟨ipv4Nat 10 0 0 0, 8⟩
  let c192 : Cidr4 := ⟨ipv4Nat 192 168 1 0, 24⟩
  let cLoop32 : Cidr4 := ⟨ipLoop, 32⟩
  let cAny : Cidr4 := ⟨0, 0⟩
  let cases : List (String × List Cidr4 × Option Nat) :=
    [ ("N08-01", [], some ipLoop)
    , ("N08-02", [c10], some ip10a)
    , ("N08-03", [c10], some ip10b)
    , ("N08-04", [c192], some ip192)
    , ("N08-05", [c10, cLoop32], some ipLoop)
    , ("N08-06", [cAny], some ip172)
    , ("N08-07", [c10], some ipLoop)
    , ("N08-08", [c192], some ip10a)
    , ("N08-09", [cLoop32], some ip192)
    , ("N08-10", [c10, c192], some ip172)
    , ("N08-11", [c10], none)
    , ("N08-12", [cLoop32], some (ipv4Nat 127 0 0 2))
    ]
  cases.map fun (id, cs, ipOpt) =>
    let expected := calloutValidateSrc cs ipOpt
    let ipStr := match ipOpt with | some ip => ipv4Str ip | none => ""
    let params := "{" ++
      s!"\"src_cidrs\": {jStrList (cs.map cidrStr)}, " ++
      s!"\"client_ip\": {jStr ipStr}" ++ "}"
    mkRow id "N08" "GHSA-p29q-ccgc-hcg7" "auth_callout" expected params

private def probeAllowedN09 (st : AuthClientState) (probeSubj probeOp : String) : Bool :=
  if probeSubj == "$SYS.REQ.USER.AUTH" then
    if probeOp == "pub" then !st.pubDeniedReqAuth else !st.subDeniedReqAuth
  else if probeSubj == "$SYS._INBOX.test1" then
    if probeOp == "pub" then !st.pubDeniedReplyInbox else !st.subDeniedReplyInbox
  else
    true

private def n09Rows : List String :=
  let base (ce ag ea svc : Bool) : AuthClientState :=
    ⟨ce, ag, ea, svc, false, false, false, false⟩
  let cases : List (String × AuthClientState × Bool × Bool × String × String) :=
    [ ("N09-01", base false false true true, false, false, "$SYS.REQ.USER.AUTH", "sub")
    , ("N09-02", base false false true true, false, false, "$SYS._INBOX.test1", "pub")
    , ("N09-03", base false false true false, false, false, "app.orders", "pub")
    , ("N09-04", base false false true false, true, false, "app.orders", "sub")
    , ("N09-05", base false false false false, false, false, "$SYS.REQ.USER.AUTH", "sub")
    , ("N09-06", base false false true true, true, true, "$SYS.REQ.USER.AUTH", "sub")
    , ("N09-07", base false false true false, false, false, "$SYS.REQ.USER.AUTH", "pub")
    , ("N09-08", base false false true false, false, false, "$SYS.REQ.USER.AUTH", "sub")
    , ("N09-09", base false false true false, false, false, "$SYS._INBOX.test1", "pub")
    , ("N09-10", base false false true false, false, false, "$SYS._INBOX.test1", "sub")
    , ("N09-11", base true true false false, false, false, "$SYS.REQ.USER.AUTH", "sub")
    , ("N09-12", base false false true false, true, true, "$SYS.REQ.USER.AUTH", "sub")
    ]
  cases.map fun (id, st0, doRefresh, clearNil, subj, op) =>
    let st1 := applyDenyAuthCalloutSubjects st0
    let st2 := if doRefresh then updateDefaultPermsStep st1 clearNil else st1
    let expected := probeAllowedN09 st2 subj op
    let params := "{" ++
      s!"\"configured_account_empty\": {jBool st0.configuredAccountEmpty}, " ++
      s!"\"account_is_global\": {jBool st0.accountIsGlobal}, " ++
      s!"\"external_auth_active\": {jBool st0.externalAuthActive}, " ++
      s!"\"is_auth_service_user\": {jBool st0.isAuthServiceUser}, " ++
      s!"\"refresh_default_perms\": {jBool doRefresh}, " ++
      s!"\"clear_to_nil\": {jBool clearNil}, " ++
      s!"\"probe_subject\": {jStr subj}, \"probe_op\": {jStr op}" ++ "}"
    mkRow id "N09" "GHSA-7mrx-vpq7-fhmp" "auth_callout" expected params

private def n10Rows : List String :=
  -- Tests whether `userSubCell.deny` or `userPubCell.deny` contains a given deny ID after hub mutation.
  -- 6 accept (true: user retains original deny OR hub retains hub-added deny),
  -- 6 reject (false: hub-added deny MUST NOT leak into shared user Subscribe/Publish deny lists).
  let cases : List (String × List Nat × List Nat × Nat × Nat × String × Nat) :=
    [ ("N10-01", [1], [2], 91, 92, "user_sub_has", 1)
    , ("N10-02", [1], [2], 91, 92, "user_pub_has", 2)
    , ("N10-03", [3, 4], [5], 93, 94, "hub_import_has", 93)
    , ("N10-04", [3, 4], [5], 93, 94, "hub_export_has", 94)
    , ("N10-05", [], [], 95, 96, "hub_import_has", 95)
    , ("N10-06", [7], [8], 97, 98, "user_sub_has", 7)
    , ("N10-07", [1], [2], 91, 92, "user_sub_has", 91)
    , ("N10-08", [1], [2], 91, 92, "user_pub_has", 92)
    , ("N10-09", [], [], 93, 94, "user_sub_has", 93)
    , ("N10-10", [], [], 93, 94, "user_pub_has", 94)
    , ("N10-11", [7], [8], 95, 96, "user_sub_has", 95)
    , ("N10-12", [7], [8], 97, 98, "user_pub_has", 98)
    ]
  cases.map fun (id, initSub, initPub, addImp, addExp, target, probeId) =>
    let h0 := initHubLeafPerms ⟨1, [10], initSub⟩ ⟨2, [20], initPub⟩
    let h1 := appendHubDeny h0 addImp addExp
    let listToCheck :=
      if target == "user_sub_has" then h1.userSubCell.deny
      else if target == "user_pub_has" then h1.userPubCell.deny
      else if target == "hub_import_has" then h1.hubImportDeny
      else h1.hubExportDeny
    let expected := listContainsNat listToCheck probeId
    let params := "{" ++
      s!"\"init_sub_deny\": [" ++ String.intercalate ", " (initSub.map toString) ++ "], " ++
      s!"\"init_pub_deny\": [" ++ String.intercalate ", " (initPub.map toString) ++ "], " ++
      s!"\"hub_add_import_deny\": {addImp}, \"hub_add_export_deny\": {addExp}, " ++
      s!"\"target\": {jStr target}, \"probe_id\": {probeId}" ++ "}"
    mkRow id "N10" "GHSA-p849-62j6-rhc5" "leafnode_isolation" expected params

private def leafClassStr : LeafSubjectClass → String
  | .serviceReply => "service_reply"
  | .jsAck => "js_ack"
  | .regular => "regular"

private def n11Rows : List String :=
  let cases : List (String × String × LeafMsgCtx) :=
    [ ("N11-01", "_R_.abc.1", ⟨.serviceReply, false, false, false, false, false⟩)
    , ("N11-02", "_R_.xyz.9", ⟨.serviceReply, true, false, false, false, false⟩)
    , ("N11-03", "$JS.ACK.orders.c1.1.1.1.0.0", ⟨.jsAck, false, false, false, true, false⟩)
    , ("N11-04", "$JS.ACK.orders.c1.1.1.1.0.0", ⟨.jsAck, true, true, false, false, false⟩)
    , ("N11-05", "$JS.ACK.orders.c1.1.1.1.0.0", ⟨.jsAck, true, false, true, false, false⟩)
    , ("N11-06", "app.orders.created", ⟨.regular, false, false, false, true, false⟩)
    , ("N11-07", "$JS.ACK.orders.c1.1.1.1.0.0", ⟨.jsAck, false, false, false, false, false⟩)
    , ("N11-08", "$JS.ACK.billing.c2.1.2.3.4.0", ⟨.jsAck, false, false, true, false, false⟩)
    , ("N11-09", "$JS.ACK.orders.c1.1.1.1.0.0", ⟨.jsAck, true, false, false, false, false⟩)
    , ("N11-10", "$JS.ACK.orders.c1.1.1.1.0.0", ⟨.jsAck, true, false, false, true, false⟩)
    , ("N11-11", "app.orders.secret", ⟨.regular, false, false, false, false, false⟩)
    , ("N11-12", "app.orders.secret", ⟨.regular, true, false, false, false, false⟩)
    ]
  cases.map fun (id, subj, ctx) =>
    let expected := leafMsgAllowed ctx
    let params := "{" ++
      s!"\"subject\": {jStr subj}, \"subject_class\": {jStr (leafClassStr ctx.subjectClass)}, " ++
      s!"\"is_spoke\": {jBool ctx.isSpoke}, \"is_gw_routed\": {jBool ctx.isGatewayRouted}, " ++
      s!"\"receive_allowed\": {jBool ctx.receiveAllowed}, \"send_allowed\": {jBool ctx.sendAllowed}, " ++
      s!"\"response_tracked\": {jBool ctx.responseTracked}" ++ "}"
    mkRow id "N11" "GHSA-fwrx-9r9q-h7p4" "leafnode_isolation" expected params

private def n12Rows : List String :=
  let cases : List (String × RouteAddCtx) :=
    [ ("N12-01", ⟨1, -1, 0, 0, false, false⟩)
    , ("N12-02", ⟨3, 3, 0, 0, false, false⟩)
    , ("N12-03", ⟨3, 3, 3, 0, false, true⟩)
    , ("N12-04", ⟨3, 3, 3, 0, false, false⟩)
    , ("N12-05", ⟨3, 3, 3, 2, false, false⟩)
    , ("N12-06", ⟨2, 2, 4, 3, false, false⟩)
    , ("N12-07", ⟨1, -1, 0, 1, false, false⟩)
    , ("N12-08", ⟨1, -1, 0, 5, false, false⟩)
    , ("N12-09", ⟨3, 3, 0, -1, false, false⟩)
    , ("N12-10", ⟨1, -1, 3, 1, false, false⟩)
    , ("N12-11", ⟨3, 3, 3, 1, false, true⟩)
    , ("N12-12", ⟨3, 3, 3, 3, false, false⟩)
    ]
  cases.map fun (id, ctx) =>
    let expected := match addRouteValidate ctx with
      | .accept _ _ => true
      | .rejectProtoViolation => false
    let params := "{" ++
      s!"\"local_routes_pool_size\": {ctx.localRoutesPoolSize}, " ++
      s!"\"local_cluster_pool_opt\": {ctx.localClusterPoolOpt}, " ++
      s!"\"info_route_pool_size\": {ctx.infoRoutePoolSize}, " ++
      s!"\"info_route_pool_idx\": {ctx.infoRoutePoolIdx}, " ++
      s!"\"has_account_name\": {jBool ctx.hasAccountName}, " ++
      s!"\"did_solicit\": {jBool ctx.didSolicit}" ++ "}"
    mkRow id "N12" "GHSA-4fpp-8grw-j976" "cluster_route" expected params

def buildGoldenVectorsJson : String :=
  let rows :=
    n01Rows ++ n02Rows ++ n03Rows ++ n04Rows ++
    n05Rows ++ n06Rows ++ n07Rows ++ n08Rows ++
    n09Rows ++ n10Rows ++ n11Rows ++ n12Rows
  let total := rows.length
  "{\n" ++
  "  \"schema_version\": \"1.0.0\",\n" ++
  "  \"upstream_target\": \"nats-io/nats-server@v2.15.4\",\n" ++
  "  \"upstream_commit\": \"0045630c9d65e23d6173642b071d4c5d78d0de87\",\n" ++
  s!"  \"total_vectors\": {total},\n" ++
  "  \"advisories_covered\": 12,\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" rows ++ "\n" ++
  "  ]\n" ++
  "}\n"

def main (args : List String) : IO Unit := do
  let payload := buildGoldenVectorsJson
  if args.contains "--stdout" then
    IO.print payload
  else
    IO.FS.writeFile (System.FilePath.mk "../artifacts/golden_vectors.json") payload
    IO.println "Wrote ../artifacts/golden_vectors.json (144 vectors across N01-N12)"
