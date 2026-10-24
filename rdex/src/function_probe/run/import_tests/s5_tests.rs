//! S5: contracts at import trampolines, with ordinary in-image execution.
use super::*;
use crate::crt_helpers::*;

fn helper(slot: u32, kind: CrtHelperKind) -> CrtHelper {
    let alloca = matches!(
        kind,
        CrtHelperKind::AllocaProbe | CrtHelperKind::AllocaProbeAligned { .. }
    );
    CrtHelper {
        body: HelperBody::Imported {
            slot_rva: slot,
            library: "kernel32.dll".into(),
            name: "Role".into(),
        },
        kind: kind.clone(),
        identity: Identity {
            tier: Tier::Proven,
            decided_by: IdentitySource::Name {
                source: CrtHelperNameSource::ImportDirectory,
                name: "Role".into(),
            },
        },
        effect: Effect::ByName {
            abi: HelperAbi {
                reads: if alloca { GprSet::RAX } else { GprSet::EMPTY },
                may_clobber: if alloca { GprSet::RAX } else { GprSet::EMPTY },
                flags_clobbered: true,
                sp: if alloca {
                    SpEffect::DownByRegister {
                        register: 0,
                        align: match kind {
                            CrtHelperKind::AllocaProbeAligned { align } => Some(align),
                            _ => None,
                        },
                    }
                } else {
                    SpEffect::Balanced
                },
                exit: HelperExit::Returns,
                stack_touch: StackTouch::ProbesDescending,
            },
        },
        anchor_sites: 1,
    }
}
fn helpers(helper: CrtHelper) -> CrtHelpers {
    let mut result = CrtHelpers::default();
    result.helpers.push(helper);
    result
}
fn has(r: &ProbeReport, code: &str) -> bool {
    r.findings.entries.iter().any(|f| f.code == code)
}
fn alloca_body(local: bool, rounds: bool) -> (PeProcess, CrtHelpers) {
    let blob = imports(false, &["Role"]);
    let mut code = vec![0x55, 0x89, 0xe5, 0xb8, 1, 0x10, 0, 0]; // save frame; eax=1001
    if local {
        code.extend_from_slice(&[0xe8, 0xf3, 0, 0, 0]);
    }
    // call 1100
    else {
        call(&mut code, false, blob.slot_of("Role"), false);
    }
    code.extend_from_slice(&[0x89, 0xe3, 0x89, 0xec, 0x5d, 0xc3]); // capture ESP; restore frame; ret
    if local {
        code.resize(0x100, 0x90);
        if rounds {
            // Real helper's scratch push/pop and rounding of EAX based on
            // the caller's post-return ESP, then a tail jump to plain alloca.
            code.extend_from_slice(&[
                0x51, 0x8d, 0x4c, 0x24, 8, 0x29, 0xc1, 0x83, 0xe1, 15, 0x01, 0xc8, 0x59,
            ]);
        }
        call(&mut code, false, blob.slot_of("Role"), true);
    }
    let p = file(false, &blob, code);
    let mut h = helper(
        blob.slot_of("Role"),
        CrtHelperKind::AllocaProbeAligned { align: 16 },
    );
    if local {
        h.body = HelperBody::InImage {
            rva: 0x1100,
            thunks: vec![],
        };
        if let Effect::ByName { abi } = &mut h.effect {
            abi.exit = HelperExit::TransfersToImport {
                import: "kernel32.dll!Role".into(),
            };
        }
    }
    (p, helpers(h))
}
#[test]
fn t_h1_h1a_h2_import_alloca_moves_stack_and_poisons_only_may_clobber() {
    for aligned in [false, true] {
        let (p, mut h) = alloca_body(false, false);
        if !aligned {
            h.helpers[0].kind = CrtHelperKind::AllocaProbe;
            if let Effect::ByName { abi } = &mut h.helpers[0].effect {
                abi.sp = SpEffect::DownByRegister {
                    register: 0,
                    align: None,
                };
            }
        }
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        let entry = r.regs_entry.gpr[4];
        assert_eq!((entry - 8) % 16, 4, "helper entry ESP must be 4 mod 16");
        let expected = if aligned {
            (entry - 4 - 0x1001) & !15
        } else {
            entry - 4 - 0x1001
        };
        assert_eq!(r.regs_after.gpr[3], expected);
        assert_eq!(r.callee_pop(), Some(0));
        assert_eq!(r.reg_provenance.gpr[0], Provenance::Poisoned { call: 0 });
        assert_eq!(r.regs_after.gpr[0], gpr_poison(true, r.poison_base, 0, 0));
        assert_eq!(r.regs_after.gpr[1], r.regs_entry.gpr[1]);
        assert!(matches!(
            &r.calls[0].modelled,
            CallModel::CrtContract {
                tier: Tier::Inferred,
                ..
            }
        ));
        assert_eq!(r.calls[0].returned, None);
        assert!(has(&r, "PE0342"));
        assert!(!has(&r, "PE0338"));
        assert_eq!(
            r,
            probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap()
        );
        assert!(matches!(
            probe_function(&mut env, &input(&p)).unwrap().ending,
            ProbeEnding::StoppedAtUnmodelledImport { .. }
        ));
    }
}
#[test]
fn t_h4_h5_local_rounding_executes_once_and_checks_its_precondition() {
    for rounds in [false, true] {
        let (p, h) = alloca_body(true, rounds);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(
            &mut env,
            &input(&p)
                .with_crt_helpers(&h)
                .with_unmodelled(UnmodelledPolicy::ContinueUnchecked),
        )
        .unwrap();
        if rounds {
            assert_eq!(r.ending, ProbeEnding::Returned);
            assert_eq!(
                r.regs_after.gpr[3],
                (r.regs_entry.gpr[4] - 4 - 0x1001) & !15
            );
            assert!(matches!(
                r.calls[0].modelled,
                CallModel::CrtContract {
                    kind: CrtHelperKind::AllocaProbe,
                    ..
                }
            ));
            assert!(r.steps >= 16);
            assert!(
                r.writes.iter().any(
                    |w| w.start <= r.regs_entry.gpr[4] - 12 && w.end >= r.regs_entry.gpr[4] - 8
                )
            );
            assert_eq!(r.bytes_written, 12); // frame save, CALL, helper scratch save
        } else {
            assert!(matches!(
                r.ending,
                ProbeEnding::StoppedAtUnmodelledImport { .. }
            ));
            assert!(has(&r, "PE0346"));
            assert!(!has(&r, "PE0342"));
            assert_eq!(r.unchecked_from_step, None);
            assert_eq!(r.regs_after.gpr[0], 0x1001);
        }
    }
}
#[test]
fn t_h6_alloca_underflow_or_below_stack_never_wraps() {
    let blob = imports(false, &["Role"]);
    let mut code = vec![];
    call(&mut code, false, blob.slot_of("Role"), true);
    let p = file(false, &blob, code);
    let h = helpers(helper(blob.slot_of("Role"), CrtHelperKind::AllocaProbe));
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    for size in [None, Some(0x1000_0000), Some(0xffff_fff0)] {
        let mut i = input(&p).with_crt_helpers(&h);
        i.sentinels.kind = SentinelKind::Plain;
        if let Some(size) = size {
            i.sentinels.plain_gpr[0].1 = size;
        }
        let r = probe_function(&mut env, &i).unwrap();
        if size == Some(0xffff_fff0) {
            assert!(u64::from(0xffff_fff0u32) > r.regs_entry.gpr[4] + 4);
            assert!(matches!(
                r.ending,
                ProbeEnding::StackOutOfRange {
                    requested: 0xffff_fff0,
                    ..
                }
            ));
        } else {
            assert!(matches!(
                r.ending,
                ProbeEnding::UnmappedAccess {
                    kind: AccessKind::Write,
                    ..
                }
            ));
        }
        assert_eq!(r.regs_after.gpr[4], r.regs_entry.gpr[4]);
        assert_ne!(r.reg_provenance.gpr[0], Provenance::Poisoned { call: 0 });
    }
}
#[test]
fn stack_probe_preserves_input_and_all_other_registers_at_both_widths() {
    for wide in [false, true] {
        let blob = imports(wide, &["Role"]);
        let mut code = vec![];
        call(&mut code, wide, blob.slot_of("Role"), true);
        let p = file(wide, &blob, code);
        let h = helpers(helper(blob.slot_of("Role"), CrtHelperKind::StackProbe));
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert_eq!(r.callee_pop(), Some(0));
        for n in (0..r.regs_entry.gpr.len()).filter(|n| *n != 4) {
            assert_eq!(r.regs_after.gpr[n], r.regs_entry.gpr[n]);
        }
        assert_eq!(r.regs_after.xmm, r.regs_entry.xmm);
    }
}
#[test]
fn t_h3_cookie_match_provenance_and_mismatch_fast_fail_match_int29() {
    for wide in [false, true] {
        let blob = imports(wide, &["Role"]);
        let mut code = vec![];
        call(&mut code, wide, blob.slot_of("Role"), true);
        let p = file(wide, &blob, code);
        let mut h = helper(blob.slot_of("Role"), CrtHelperKind::SecurityCheckCookie);
        let cookie = if wide {
            0x00002b992ddfa232u64
        } else {
            0xbb40e64e
        };
        if let Effect::ByName { abi } = &mut h.effect {
            abi.may_clobber = if wide { GprSet::RCX } else { GprSet::EMPTY };
            abi.exit = HelperExit::ReturnsUnlessCookieMismatch {
                cookie_va: base(wide) + 0x2f00,
                on_mismatch: MismatchPath::Ends(RunEnding::Interrupt {
                    vector: 0x29,
                    code: 2,
                }),
            };
        }
        let h = helpers(h);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        env.state
            .engine()
            .memory
            .write_code(base(wide) + 0x2f00, &cookie.to_le_bytes())
            .unwrap();
        env.state.retake_snapshot();
        for matches in [false, true] {
            let mut i = input(&p).with_crt_helpers(&h);
            i.sentinels.kind = SentinelKind::Plain;
            i.sentinels.plain_gpr[1].1 = cookie ^ u64::from(!matches);
            let r = probe_function(&mut env, &i).unwrap();
            if matches {
                assert_eq!(r.ending, ProbeEnding::Returned);
                assert_eq!(
                    r.regs_after.gpr[1],
                    if wide { cookie.rotate_left(16) } else { cookie }
                );
                if wide {
                    assert!(matches!(
                        r.reg_provenance.gpr[1],
                        Provenance::CrtContract {
                            call: 0,
                            tier: Tier::Inferred
                        }
                    ));
                }
            } else {
                assert_eq!(
                    r.ending,
                    ProbeEnding::FastFail {
                        code: 2,
                        at: base(wide) + 0x1000
                    }
                );
            }
        }
        let executed = file(
            wide,
            &imports(wide, &[]),
            vec![0xb9, 2, 0, 0, 0, 0xcd, 0x29],
        );
        let mut env = ProbeEnvironment::new(&executed, executed.image()).unwrap();
        assert_eq!(
            probe_function(&mut env, &input(&executed)).unwrap().ending,
            ProbeEnding::FastFail {
                code: 2,
                at: base(wide) + 0x1005
            }
        );
    }
}

#[test]
fn conflicting_contracts_stay_refused_and_a_shim_wins_over_any_contract() {
    let blob = imports(true, &["Role"]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of("Role"), true);
    let p = file(true, &blob, code);
    let first = helper(blob.slot_of("Role"), CrtHelperKind::StackProbe);
    let mut h = helpers(first.clone());
    h.helpers
        .push(helper(blob.slot_of("Role"), CrtHelperKind::ReportGsFailure));
    h.helpers.push(first);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let r = probe_function(
        &mut env,
        &input(&p)
            .with_crt_helpers(&h)
            .with_unmodelled(UnmodelledPolicy::ContinueUnchecked),
    )
    .unwrap();
    assert!(matches!(
        r.ending,
        ProbeEnding::StoppedAtUnmodelledImport { .. }
    ));
    assert!(has(&r, "PE0346"));
    assert_eq!(r.unchecked_from_step, None);
    let blob = imports(true, &["GetProcessHeap"]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of("GetProcessHeap"), true);
    let p = file(true, &blob, code);
    let h = helpers(helper(
        blob.slot_of("GetProcessHeap"),
        CrtHelperKind::ReportGsFailure,
    ));
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let r = probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert_eq!(r.calls[0].modelled, CallModel::Shim);
    assert!(!has(&r, "PE0342"));
}
#[test]
fn observed_contract_and_cookie_copy_keep_their_tier_past_call_log_cap() {
    let blob = imports(true, &["Role"]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of("Role"), false);
    code.extend_from_slice(&[0x48, 0x89, 0xcb, 0xc3]); // copy contract-set RCX to RBX
    let p = file(true, &blob, code);
    let mut h = helper(blob.slot_of("Role"), CrtHelperKind::SecurityCheckCookie);
    let mut abi = h.effect.usable_abi().unwrap().clone();
    abi.may_clobber = GprSet::RCX;
    abi.exit = HelperExit::ReturnsUnlessCookieMismatch {
        cookie_va: base(true) + 0x2f00,
        on_mismatch: MismatchPath::Ends(RunEnding::Interrupt {
            vector: 0x29,
            code: 2,
        }),
    };
    h.effect = Effect::Observed { abi, runs: vec![] };
    let h = helpers(h);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let cookie = 0x00002b992ddfa232u64;
    env.state
        .engine()
        .memory
        .write_code(base(true) + 0x2f00, &cookie.to_le_bytes())
        .unwrap();
    env.state.retake_snapshot();
    let mut i = input(&p).with_crt_helpers(&h);
    i.sentinels.kind = SentinelKind::Plain;
    i.sentinels.plain_gpr[1].1 = cookie;
    i.limits.max_calls_recorded = 0;
    let r = probe_function(&mut env, &i).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert!(r.calls.is_empty());
    assert_eq!(r.calls_truncated, 1);
    assert!(matches!(
        r.reg_provenance.gpr[3],
        Provenance::CrtContract {
            call: 0,
            tier: Tier::Observed { .. }
        }
    ));
    assert_eq!(r.reg_provenance.gpr[3], r.reg_provenance.gpr[1]);
    assert!(matches!(r.register_tier(3), Some(Tier::Observed { .. })));
    let tier = format!("{:?}", r.register_tier(3));
    assert!(tier.contains("r22-"), "derived Observed id: {tier}");
    assert_eq!(r, probe_function(&mut env, &i).unwrap());
}
#[test]
fn contract_fallback_also_runs_inside_an_exception_handler() {
    let blob = imports(true, &["MissingHandler"]);
    let mut code = vec![0x90; 0x200];
    code[..5].copy_from_slice(&[0x31, 0xc9, 0xf7, 0xf1, 0xc3]);
    // A nested (non-dispatcher-direct) handler calls a StackProbe contract,
    // then explicitly returns ContinueSearch. It reaches the original fault.
    let mut handler = vec![0x48, 0x83, 0xec, 0x28, 0xff, 0x15];
    handler.extend_from_slice(&(blob.slot_of("MissingHandler") - 0x110a).to_le_bytes());
    handler.extend_from_slice(&[0xb8, 1, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
    code[0x100..0x100 + handler.len()].copy_from_slice(&handler);
    let p = handler_process(code, &blob, 0x1100, base(true));
    let h = helpers(helper(
        blob.slot_of("MissingHandler"),
        CrtHelperKind::StackProbe,
    ));
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let r = probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap();
    assert!(matches!(
        r.ending,
        ProbeEnding::GuestException {
            code: 0xc0000094,
            ..
        }
    ));
    assert!(
        r.calls
            .iter()
            .any(|c| matches!(c.modelled, CallModel::CrtContract { .. }))
    );
    assert!(has(&r, "PE0342"));
    assert_eq!(r.guest_handler_dispatches, 1);
    assert_eq!(
        r,
        probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap()
    );
}

#[test]
fn cookie_contract_small_values_share_the_model_match_floor() {
    let blob = imports(true, &["Role"]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of("Role"), true);
    let p = file(true, &blob, code);
    let mut h = helper(blob.slot_of("Role"), CrtHelperKind::SecurityCheckCookie);
    if let Effect::ByName { abi } = &mut h.effect {
        abi.may_clobber = GprSet::RCX;
        abi.exit = HelperExit::ReturnsUnlessCookieMismatch {
            cookie_va: base(true) + 0x2f00,
            on_mismatch: MismatchPath::Ends(RunEnding::Interrupt {
                vector: 0x29,
                code: 2,
            }),
        };
    }
    let h = helpers(h);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    for cookie in [0u64, u64::MAX] {
        env.state
            .engine()
            .memory
            .write_code(base(true) + 0x2f00, &cookie.to_le_bytes())
            .unwrap();
        env.state.retake_snapshot();
        let mut i = input(&p).with_crt_helpers(&h);
        i.sentinels.kind = SentinelKind::Plain;
        i.sentinels.plain_gpr[1].1 = cookie;
        i.sentinels.plain_gpr[3].1 = cookie;
        let r = probe_function(&mut env, &i).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert_eq!(r.regs_after.gpr[1], cookie.rotate_left(16));
        assert_eq!(r.reg_provenance.gpr[1], Provenance::Run);
        assert_eq!(
            r.reg_provenance.gpr[3],
            Provenance::Run,
            "small model answers must not mislabel an independently equal register"
        );
        assert!(matches!(r.calls[0].modelled, CallModel::CrtContract { .. }));
    }
}

#[test]
fn helper_preconditions_are_scoped_to_each_body_not_the_shared_slot() {
    let blob = imports(false, &["Role"]);
    let mut code = vec![0x90; 0x300];
    let mut h = CrtHelpers::default();
    for (offset, align) in [(0u32, 8u8), (0x40, 16), (0x80, 0)] {
        let mut caller = vec![0x55, 0x89, 0xe5, 0xb8, 9, 0x10, 0, 0];
        if align != 0 {
            let body = 0x1100 + offset;
            caller.push(0xe8);
            caller.extend_from_slice(&(body - (0x1000 + offset + 13)).to_le_bytes());
            let mut bytes = vec![
                0x51,
                0x8d,
                0x4c,
                0x24,
                8,
                0x29,
                0xc1,
                0x83,
                0xe1,
                align - 1,
                0x01,
                0xc8,
                0x59,
            ];
            call(&mut bytes, false, blob.slot_of("Role"), true);
            let at = (body - 0x1000) as usize;
            code[at..at + bytes.len()].copy_from_slice(&bytes);
            let mut role = helper(
                blob.slot_of("Role"),
                CrtHelperKind::AllocaProbeAligned { align },
            );
            role.body = HelperBody::InImage {
                rva: body,
                thunks: vec![],
            };
            if let Effect::ByName { abi } = &mut role.effect {
                abi.exit = HelperExit::TransfersToImport {
                    import: "kernel32.dll!Role".into(),
                };
            }
            h.helpers.push(role);
        } else {
            call(&mut caller, false, blob.slot_of("Role"), false);
        }
        caller.extend_from_slice(&[0x89, 0xe3, 0x89, 0xec, 0x5d, 0xc3]);
        code[offset as usize..offset as usize + caller.len()].copy_from_slice(&caller);
    }
    let p = file(false, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    for (offset, align) in [(0, 8u64), (0x40, 16), (0x80, 0)] {
        let mut i = input(&p).with_crt_helpers(&h);
        i.entry_va += offset;
        let r = probe_function(&mut env, &i).unwrap();
        assert_eq!(
            r.ending,
            ProbeEnding::Returned,
            "offset {offset:x}: {:?}",
            r.findings
        );
        assert!(!has(&r, "PE0346"));
        if align == 8 {
            assert_eq!(
                r.regs_after.gpr[3] % 16,
                8,
                "the _8 path must not accidentally satisfy _16"
            );
        }
        let raw = r.regs_entry.gpr[4] - 4 - 0x1009;
        assert_eq!(
            r.regs_after.gpr[3],
            if align == 0 { raw } else { raw & !(align - 1) }
        );
    }
}

#[test]
fn helper_cache_rebuilds_after_public_role_mutation() {
    let (p, mut h) = alloca_body(false, false);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let before = probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap();
    h.helpers[0].kind = CrtHelperKind::AllocaProbe;
    if let Effect::ByName { abi } = &mut h.helpers[0].effect {
        abi.sp = SpEffect::DownByRegister {
            register: 0,
            align: None,
        };
    }
    let after = probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap();
    assert_eq!(after.ending, ProbeEnding::Returned);
    assert_ne!(before.run_id, after.run_id);
    assert_ne!(before.regs_after.gpr[3], after.regs_after.gpr[3]);
    assert_eq!(
        after,
        probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap()
    );
}

#[test]
fn overlapping_alignment_proofs_refuse_instead_of_first_wins() {
    let (p, mut h) = alloca_body(true, true);
    let mut other = h.helpers[0].clone();
    let CrtHelperKind::AllocaProbeAligned { align } = other.kind else {
        panic!("aligned fixture")
    };
    other.kind = CrtHelperKind::AllocaProbeAligned {
        align: if align == 16 { 8 } else { 16 },
    };
    h.helpers.push(other);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let r = probe_function(&mut env, &input(&p).with_crt_helpers(&h)).unwrap();
    assert!(matches!(
        r.ending,
        ProbeEnding::StoppedAtUnmodelledImport { .. }
    ));
    assert!(has(&r, "PE0346"));
    let mut assist = crate::winapi::probe_assist::TrampolineAssist::new(true, 0, BTreeMap::new());
    assist.preconditions.insert(1, ([10].into(), Some(8)));
    assist.preconditions.insert(2, ([10].into(), Some(16)));
    assert!(assist.alignment_at(Some(10)).is_err());
}
