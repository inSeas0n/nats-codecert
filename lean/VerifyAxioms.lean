/-
  VerifyAxioms.lean — Pure-Init `#guard_msgs` Axiom Lock across all NatsCodeCert theorems.
  Axiom ceiling: strictly <= {propext} (ZERO Classical.choice, ZERO Quot.sound, ZERO sorryAx).
-/
import NatsCodeCert

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n01_ocsp_mqtt_scope_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n01_ocsp_mqtt_scope_sound

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n01_mqtt_opts_independent_of_toplevel' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n01_mqtt_opts_independent_of_toplevel

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n01_mqtt_disabled_no_binding' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n01_mqtt_disabled_no_binding

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_cert_mapped_empty_pwd_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_cert_mapped_empty_pwd_rejected

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_canTLSMap_standard_listener' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_canTLSMap_standard_listener

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_canTLSMap_websocket_listener' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_canTLSMap_websocket_listener

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_canTLSMap_mqtt_ws_listener' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_canTLSMap_mqtt_ws_listener

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_canTLSMap_leafnode_no_own_creds' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_canTLSMap_leafnode_no_own_creds

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_tlsMap_listener_allows_cert_user' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_tlsMap_listener_allows_cert_user

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_no_auth_user_still_permitted' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_no_auth_user_still_permitted

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n02_passworded_user_unaffected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n02_passworded_user_unaffected

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n03_ocsp_serial_binding_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n03_ocsp_serial_binding_sound

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n03_mismatched_serial_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n03_mismatched_serial_rejected

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n03_revoked_status_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n03_revoked_status_rejected

/-- info: 'NatsCodeCert.Proofs.OcspListenerProofs.n03_invalid_delegation_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.OcspListenerProofs.n03_invalid_delegation_rejected

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_callout_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_callout_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_runs_pipeline_and_clears_timer' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_runs_pipeline_and_clears_timer

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_accepted_when_callout_approves' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n04_ping_first_accepted_when_callout_approves

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n05_auth_users_identity_bound_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n05_auth_users_identity_bound_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n05_raw_client_user_noninterference' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n05_raw_client_user_noninterference

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n05_unauthenticated_never_skips' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n05_unauthenticated_never_skips

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n05_single_user_with_token_never_skips' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n05_single_user_with_token_never_skips

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n06_scoped_proxy_required_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n06_scoped_proxy_required_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n06_base_proxy_required_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n06_base_proxy_required_preserved

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n06_trusted_proxy_always_passes' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n06_trusted_proxy_always_passes

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n07_callout_conn_types_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n07_callout_conn_types_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n07_template_restriction_overrides_empty_base' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n07_template_restriction_overrides_empty_base

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n07_unrestricted_allows_any_conn_type' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n07_unrestricted_allows_any_conn_type

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n08_callout_src_cidr_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n08_callout_src_cidr_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n08_missing_ip_rejected_when_src_nonempty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n08_missing_ip_rejected_when_src_nonempty

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n08_empty_src_allows_all' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n08_empty_src_allows_all

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n08_invalid_prefix_len_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n08_invalid_prefix_len_rejected

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n08_slash32_exact_match' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n08_slash32_exact_match

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n09_auth_callout_deny_inv_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n09_auth_callout_deny_inv_preserved

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n09_auth_callout_deny_reachable_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n09_auth_callout_deny_reachable_sound

/-- info: 'NatsCodeCert.Proofs.AuthCalloutProofs.n09_programmatic_global_account_default_denied' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.AuthCalloutProofs.n09_programmatic_global_account_default_denied

/-- info: 'NatsCodeCert.Proofs.LeafnodeIsolationProofs.n10_hub_leaf_clone_inv_preserved' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.LeafnodeIsolationProofs.n10_hub_leaf_clone_inv_preserved

/-- info: 'NatsCodeCert.Proofs.LeafnodeIsolationProofs.n10_hub_leaf_clone_isolation_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.LeafnodeIsolationProofs.n10_hub_leaf_clone_isolation_sound

/-- info: 'NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_leaf_js_ack_no_exemption_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_leaf_js_ack_no_exemption_sound

/-- info: 'NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_service_reply_still_exempt' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_service_reply_still_exempt

/-- info: 'NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_js_ack_allowed_when_send_explicitly_permitted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_js_ack_allowed_when_send_explicitly_permitted

/-- info: 'NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_spoke_gateway_routed_still_allowed' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.LeafnodeIsolationProofs.n11_spoke_gateway_routed_still_allowed

/-- info: 'NatsCodeCert.Proofs.RoutePoolProofs.n12_effective_pool_size_pos' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.RoutePoolProofs.n12_effective_pool_size_pos

/-- info: 'NatsCodeCert.Proofs.RoutePoolProofs.n12_non_pooled_nonzero_idx_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.RoutePoolProofs.n12_non_pooled_nonzero_idx_rejected

/-- info: 'NatsCodeCert.Proofs.RoutePoolProofs.n12_accepted_idx_always_in_bounds' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.RoutePoolProofs.n12_accepted_idx_always_in_bounds

/-- info: 'NatsCodeCert.Proofs.RoutePoolProofs.n12_route_pool_safe_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.RoutePoolProofs.n12_route_pool_safe_sound

/-- info: 'NatsCodeCert.Proofs.RoutePoolProofs.n12_non_pooled_zero_idx_no_account_accepted' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.RoutePoolProofs.n12_non_pooled_zero_idx_no_account_accepted

/-- info: 'NatsCodeCert.Proofs.RoutePoolProofs.n12_solicited_nonzero_idx_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.RoutePoolProofs.n12_solicited_nonzero_idx_rejected

/-- info: 'NatsCodeCert.Proofs.MasterSoundness.nats_server_v2_15_4_master_soundness' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.Proofs.MasterSoundness.nats_server_v2_15_4_master_soundness

/-- info: 'NatsCodeCert.BugInjection.Historical.N01.n01_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N01.n01_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N01.n01_buggy_drops_mqtt_ocsp_opts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N01.n01_buggy_drops_mqtt_ocsp_opts

/-- info: 'NatsCodeCert.BugInjection.Historical.N01.n01_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N01.n01_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N02.n02_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N02.n02_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N02.n02_buggy_accepts_empty_password' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N02.n02_buggy_accepts_empty_password

/-- info: 'NatsCodeCert.BugInjection.Historical.N02.n02_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N02.n02_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N03.n03_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N03.n03_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N03.n03_buggy_accepts_mismatched_serial' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N03.n03_buggy_accepts_mismatched_serial

/-- info: 'NatsCodeCert.BugInjection.Historical.N03.n03_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N03.n03_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N04.n04_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N04.n04_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N04.n04_buggy_bypasses_callout' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N04.n04_buggy_bypasses_callout

/-- info: 'NatsCodeCert.BugInjection.Historical.N04.n04_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N04.n04_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N05.n05_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N05.n05_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N05.n05_buggy_skips_on_spoofed_raw_user' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N05.n05_buggy_skips_on_spoofed_raw_user

/-- info: 'NatsCodeCert.BugInjection.Historical.N05.n05_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N05.n05_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N06.n06_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N06.n06_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N06.n06_buggy_allows_untrusted_jwt_and_callout' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N06.n06_buggy_allows_untrusted_jwt_and_callout

/-- info: 'NatsCodeCert.BugInjection.Historical.N06.n06_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N06.n06_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N07.n07_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N07.n07_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N07.n07_buggy_ignores_allowed_conn_types' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N07.n07_buggy_ignores_allowed_conn_types

/-- info: 'NatsCodeCert.BugInjection.Historical.N07.n07_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N07.n07_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N08.n08_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N08.n08_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N08.n08_buggy_ignores_src_cidr' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N08.n08_buggy_ignores_src_cidr

/-- info: 'NatsCodeCert.BugInjection.Historical.N08.n08_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N08.n08_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N09.n09_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N09.n09_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N09.n09a_buggy_leaves_sub_and_reply_open' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N09.n09a_buggy_leaves_sub_and_reply_open

/-- info: 'NatsCodeCert.BugInjection.Historical.N09.n09b_buggy_misses_programmatic_global_account' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N09.n09b_buggy_misses_programmatic_global_account

/-- info: 'NatsCodeCert.BugInjection.Historical.N09.n09c_buggy_refresh_drops_denies' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N09.n09c_buggy_refresh_drops_denies

/-- info: 'NatsCodeCert.BugInjection.Historical.N09.n09_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N09.n09_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N10.n10_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N10.n10_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N10.n10_buggy_corrupts_shared_user_perms' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N10.n10_buggy_corrupts_shared_user_perms

/-- info: 'NatsCodeCert.BugInjection.Historical.N10.n10_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N10.n10_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N11.n11_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N11.n11_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N11.n11_buggy_exempts_js_ack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N11.n11_buggy_exempts_js_ack

/-- info: 'NatsCodeCert.BugInjection.Historical.N11.n11_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N11.n11_disproof_buggy_violates_spec

/-- info: 'NatsCodeCert.BugInjection.Historical.N12.n12_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N12.n12_non_vacuity

/-- info: 'NatsCodeCert.BugInjection.Historical.N12.n12_buggy_accepts_oob_idx' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N12.n12_buggy_accepts_oob_idx

/-- info: 'NatsCodeCert.BugInjection.Historical.N12.n12_disproof_buggy_violates_bounds' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms NatsCodeCert.BugInjection.Historical.N12.n12_disproof_buggy_violates_bounds
