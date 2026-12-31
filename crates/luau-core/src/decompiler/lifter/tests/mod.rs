// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Per-phase test modules extracted from `lifter.rs` as part of
//! Phase B0.52P6 (part 3/3 of the split).  Each file contains the
//! regression tests for one development phase so that the main
//! `lifter/mod.rs` stays focused on production code.
//!
//! References to lifter-internal items use `super::super::` (→ `lifter`).

#[cfg(test)]
#[cfg(feature = "corpus")]
mod andchain_callfb_tests;
mod andor_forward_cmp_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod bare_return_defer_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod aux_compare_arm_escape_tests;
#[cfg(test)]
mod branch_arm_for_recovery_tests;
mod branch_merge_reg_tests;
#[cfg(test)]
mod stale_guard_constant_if_tests;
#[cfg(test)]
mod branch_seed_shape_tests;
mod branch_stale_table_seed_tests;
#[cfg(test)]
mod capture_param_global_upval_tests;
#[cfg(test)]
mod capture_stdlib_global_tests;
#[cfg(feature = "corpus")]
mod dead_init_non_call_stat_tests;
mod declared_never_assigned_param_seed_tests;
mod default_load_merge_tests;
#[cfg(test)]
mod getupval_retarget_tests;
#[cfg(feature = "corpus")]
mod guards_1029_tests;
#[cfg(test)]
mod dropped_arm_storeback_tests;
#[cfg(test)]
mod dropped_value_recovery_tests;
mod loop_exit_preload_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod loop_skip_jump_guard_tests;
#[cfg(test)]
mod merge_regs_scope_probe_tests;
#[cfg(test)]
mod multret_forward_inline_tests;
mod table_temp_closure_capture_tests;
#[cfg(test)]
mod unreachable_after_return_tests;
#[cfg(test)]
mod namecall_arg_move_not_loadk_tests;
#[cfg(test)]
mod namecall_orphan_diagnosis_tests;
mod nested_diamond_pending_table_move_tests;
mod numeric_for_shared_setup_tests;
#[cfg(feature = "corpus")]
mod oor_nonloop_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod oor_real_oracle_tests;
mod param_diamond_late_ref_capture_tests;
#[cfg(test)]
mod phase_b03_numeric_for_tests;
#[cfg(test)]
mod phase_b042_control_flow_polish_tests;
#[cfg(test)]
mod phase_b043a_bounds_check_tests;
#[cfg(test)]
mod phase_b043b_upval_inference_tests;
#[cfg(test)]
mod phase_b045a_aggressive_inline_tests;
#[cfg(test)]
mod phase_b046a_repeat_until_tests;
#[cfg(test)]
mod phase_b047_table_constructor_tests;
#[cfg(test)]
mod phase_b048_two_step_absorb_tests;
#[cfg(test)]
mod phase_b049_shadow_local_tests;
#[cfg(test)]
mod phase_b051_implicit_table_seed_tests;
#[cfg(test)]
mod phase_b051b_inline_pure_literals_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod phase_b052p5_opcode_coverage_tests;
#[cfg(test)]
mod phase_b086_b087_ternary_nil_init_tests;
#[cfg(test)]
mod phase_b092_simplify_fold_gaps_tests;
#[cfg(test)]
mod phase_b093c_if_return_bool_tests;
#[cfg(test)]
mod phase_b094_not_condition_swap_tests;
#[cfg(test)]
mod phase_b095_if_assign_bool_tests;
#[cfg(test)]
mod phase_b097_if_return_ternary_tests;
#[cfg(test)]
mod phase_c10q_kv_drop_any_name_tests;
#[cfg(test)]
mod phase_c10r_empty_fn_drop_tests;
#[cfg(test)]
mod phase_c10s_stdlib_lvalue_drop_tests;
#[cfg(test)]
mod phase_c10v_generic_prefix_drop_tests;
#[cfg(test)]
mod phase_c2_method_notation_tests;
#[cfg(test)]
mod phase_c2_multireturn_unpack_tests;
#[cfg(test)]
mod phase_c2_setlist_coalesce_tests;
#[cfg(test)]
mod phase_c2_setupval_backscan_tests;
#[cfg(test)]
mod phase_c2_upval_recurse_tests;
#[cfg(test)]
mod phase_c4_lifter_guards_tests;
#[cfg(test)]
mod phase_c5_pending_table_inline_tests;
#[cfg(test)]
mod phase_c6_require_naming_tests;
#[cfg(test)]
mod phase_c8_require_wrapper_unwrap_tests;
#[cfg(test)]
mod pinned_arm_write_tests;
#[cfg(test)]
mod pinned_table_move_tests;
#[cfg(test)]
mod ref_capture_arith_init_tests;
mod ref_capture_write_pin_tests;
mod type_guard_fold_tests;

#[cfg(test)]
mod andor_nil_call_join_tests;
mod arith_table_base_tests;
mod arith_value_join_tests;
#[cfg(feature = "corpus")]
mod arm2_or_guard_fallthrough_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod arm_and_isa_chain_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod arm_zero_result_call_chain_tests;
#[cfg(test)]
mod branch_unknown_seed_tests;
#[cfg(feature = "corpus")]
mod calls_1029_tests;
mod capture_blind_inline_tests;
#[cfg(feature = "corpus")]
mod cne_ifelse_dead_jump_tests;
#[cfg(feature = "corpus")]
mod cne_while_true_structured_else_tests;
#[cfg(feature = "corpus")]
mod combine7r_regression_tests;
#[cfg(feature = "corpus")]
mod compound_cond_if_tests;
#[cfg(test)]
mod dead_pending_table_tests;
mod declared_never_assigned_ternary_tests;
#[cfg(test)]
mod detector_rule_gating_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod dispatch_tail_for_tests;
#[cfg(test)]
mod dropped_table_key_constant_tests;
#[cfg(test)]
mod exits_on_all_paths_complexity_tests;
#[cfg(test)]
mod generic_for_short_circuit_generator_tests;
#[cfg(test)]
mod global_name_aux_tests;
#[cfg(test)]
mod leaked_global_string_tests;
#[cfg(test)]
mod loop_exit_read_carried_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod nested_for_flat_lift_tests;
#[cfg(feature = "corpus")]
mod nov01_join_value_tests;
#[cfg(feature = "corpus")]
mod nov01_loop_carry_tests;
#[cfg(feature = "corpus")]
mod nov01_stale_read_tests;
#[cfg(test)]
mod or_chain_pure_preamble_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod or_guard_body_tests;
#[cfg(test)]
mod mutable_table_loop_inline_tests;
mod return_wide_list_tests;
mod self_mutation_peek_tests;
#[cfg(test)]
mod table_escape_binding_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod tail_recompute_redeclared_local_tests;
#[cfg(test)]
mod temp_run_fold_tests;
#[cfg(feature = "corpus")]
mod upval_snapshot_tests;
#[cfg(test)]
mod vararg_unpack_width_tests;
#[cfg(test)]
mod vararg_truncation_tests;
mod while_true_if_else_body_tests;
mod while_true_tree_dispatch_tests;

#[cfg(test)]
mod p4w6_inline_naming_tests;
#[cfg(feature = "corpus")]
mod p5w11_semantic_dups_tests;
#[cfg(test)]
mod exact_self_arith_tests;
#[cfg(test)]
mod setglobal_function_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod p7w18_silently_dropped_arms_tests;
#[cfg(feature = "corpus")]
mod p8w20_gfor_open_body_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod p7w15_dropped_function_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod p9w22_multi_result_fresh_names_tests;
#[cfg(test)]
mod capture_fidelity_w21_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod p9w23_loop_rereads_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod p11w26_lost_local_decl_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod p9w24_operand_order_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod p12w30_branch_alias_tests;
#[cfg(test)]
#[cfg(feature = "corpus")]
mod p13w33_andor_tail_tests;
