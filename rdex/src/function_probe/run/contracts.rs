//! Translate usable R22 roles to bound import slots, once per probe run.
use super::*;
use crate::crt_helpers::{CrtHelper, CrtHelperKind, Effect, HelperBody, HelperExit};
use crate::winapi::probe_contract::Contract;

type Contracts = BTreeMap<u64, Result<Contract, ()>>;
fn contract(helper: &CrtHelper, image_key: &[u8]) -> Option<Contract> {
    let abi = helper.effect.usable_abi()?.clone();
    if matches!(helper.kind, CrtHelperKind::GsHandlerCheck(_)) {
        return None;
    }
    let tier = match &helper.effect {
        Effect::ByName { .. } => Tier::Inferred,
        Effect::Observed { .. } => {
            let digest = Sha256::digest(
                [
                    image_key,
                    format!("{:?}|{:?}", helper.body, helper.effect).as_bytes(),
                ]
                .concat(),
            );
            let id: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
            Tier::observed(crate::evidence::ObservedEvidence::emulation(format!(
                "r22-{id}"
            )))
        }
        Effect::Refuted { .. } => return None,
    };
    Some(Contract {
        kind: helper.kind.clone(),
        abi,
        tier,
        alignment: None,
    })
}
fn put(map: &mut Contracts, site: u64, value: Contract) {
    match map.entry(site) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(Ok(value));
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            if let Ok(old) = entry.get_mut() {
                if old.kind != value.kind
                    || old.abi != value.abi
                    || old.alignment != value.alignment
                {
                    let _ = entry.insert(Err(()));
                } else if value.tier == Tier::Inferred {
                    old.tier = Tier::Inferred;
                }
            }
        }
    }
}
pub(super) fn build(
    helpers: Option<&CrtHelpers>,
    slots: &[ProbeImportSlot],
    base: u64,
    memory: &dyn MemoryTrait,
    width: AddressWidth,
    image_key: &[u8],
) -> Contracts {
    let Some(helpers) = helpers else {
        return BTreeMap::new();
    };
    let site = |slot: &ProbeImportSlot| {
        let SlotBinding::Named { bound_as, .. } = &slot.binding else {
            return None;
        };
        if bound_as.shim_found_under.is_some() {
            return None;
        }
        match width {
            AddressWidth::Bits32 => memory.read_u32(slot.iat_va).ok().map(u64::from),
            AddressWidth::Bits64 => memory.read_u64(slot.iat_va).ok(),
        }
    };
    let mut imported = BTreeMap::new();
    for helper in &helpers.helpers {
        if let HelperBody::Imported { slot_rva, .. } = helper.body
            && let Some(slot) = base
                .checked_add(u64::from(slot_rva))
                .and_then(|va| slots.iter().find(|s| s.iat_va == va))
            && let Some(at) = site(slot)
            && let Some(value) = contract(helper, image_key)
        {
            put(&mut imported, at, value);
        }
    }
    let mut transferred = BTreeMap::new();
    for helper in &helpers.helpers {
        if !matches!(helper.body, HelperBody::InImage { .. }) {
            continue;
        }
        let Some(base_value) = contract(helper, image_key) else {
            continue;
        };
        let HelperExit::TransfersToImport { import } = base_value.abi.exit.clone() else {
            continue;
        };
        let Some((library, name)) = import.rsplit_once('!') else {
            continue;
        };
        for slot in slots {
            let matches = slot.imported_as.as_ref().is_some_and(|i| {
                crate::winapi::probe_pop::library_key(&i.library)
                    == crate::winapi::probe_pop::library_key(library)
                    && matches!(&i.name,crate::pe_imports::ImportName::Named(n) if n==name)
            });
            if !matches {
                continue;
            }
            let Some(at) = site(slot) else { continue };
            let mut value = base_value.clone();
            if let Some(existing) = imported.get(&at) {
                let Ok(existing) = existing else {
                    transferred.insert(at, Err(()));
                    continue;
                };
                value = existing.clone();
            } else {
                value.abi.exit = HelperExit::Returns;
                if let CrtHelperKind::AllocaProbeAligned { .. } = value.kind {
                    value.kind = CrtHelperKind::AllocaProbe;
                    if let crate::crt_helpers::SpEffect::DownByRegister { register, .. } =
                        value.abi.sp
                    {
                        value.abi.sp = crate::crt_helpers::SpEffect::DownByRegister {
                            register,
                            align: None,
                        };
                    }
                }
            }
            if let CrtHelperKind::AllocaProbeAligned { align } = helper.kind
                && value.kind == CrtHelperKind::AllocaProbe
            {
                value.alignment = Some(align)
            }
            put(&mut transferred, at, value);
        }
    }
    let mut result = imported;
    for (at, value) in transferred {
        if !result.get(&at).is_some_and(Result::is_err) {
            result.insert(at, value);
        }
    }
    result
}
