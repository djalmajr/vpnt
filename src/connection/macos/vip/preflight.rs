//! Per-alias preflight, write and read-back. Enumerate-then-ioctl is not
//! atomic: absence is only what the fresh snapshot observed.

use super::{Api, Target, check, refusal};
use crate::connection::ipsec::Error;
use crate::connection::macos::interfaces::Interfaces;
use std::{net::IpAddr, sync::atomic::AtomicBool, time::Instant};

/// Before each alias: current/check, a fresh snapshot, target identity/flags,
/// and only the still-unwritten VIPs must be absent. Already written VIPs must
/// stay on the owned interface, plus any tolerated foreign tunnel (UP and
/// point-to-point, not loopback) that carries the same address.
pub(super) fn assign<A: Api, F: FnMut() -> Result<(), Error>>(
    api: &mut A,
    target: &Target,
    vips: &[IpAddr],
    expires: Instant,
    cancel: &AtomicBool,
    current: &mut F,
) -> Result<(), Error> {
    for (index, &vip) in vips.iter().enumerate() {
        current()?;
        check(expires, cancel)?;
        let snapshot = api.interfaces().map_err(|_| Error::Unavailable)?;
        check(expires, cancel)?;
        preflight_next(&snapshot, target, &vips[..index], &vips[index..])?;
        check(expires, cancel)?;
        current()?;
        check(expires, cancel)?;
        api.assign(&target.name, vip)
            .map_err(|_| Error::Unavailable)?;
        check(expires, cancel)?;
        let after = api.interfaces().map_err(|_| Error::Unavailable)?;
        check(expires, cancel)?;
        verify(&after, target, &vips[..=index])?;
    }
    Ok(())
}

/// One target predicate for preflight, post-write verify and public health.
fn owned_target<'a>(
    interfaces: &'a Interfaces,
    target: &Target,
) -> Result<&'a super::super::interfaces::Interface, Error> {
    let owned = interfaces.entries.get(&target.name).ok_or(Error::Changed)?;
    if owned.index != target.index
        || owned.flags & (libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32)
            != libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32
    {
        return Err(Error::Changed);
    }
    Ok(owned)
}

fn preflight_next(
    interfaces: &Interfaces,
    target: &Target,
    written: &[IpAddr],
    pending: &[IpAddr],
) -> Result<(), Error> {
    let owned = owned_target(interfaces, target)?;
    for vip in written {
        if !owned.addresses.contains(vip) {
            return Err(Error::Changed);
        }
        if let Some(name) = foreign_violates(interfaces, target, *vip) {
            return Err(refusal(*vip, name));
        }
    }
    for vip in pending {
        if let Some(interface) = interfaces.entries.values().find(|interface| {
            interface.addresses.contains(vip)
                && (interface.name == target.name || !interface.tolerated_foreign())
        }) {
            return Err(refusal(*vip, &interface.name));
        }
    }
    Ok(())
}

pub(super) fn verify(
    interfaces: &Interfaces,
    target: &Target,
    expected: &[IpAddr],
) -> Result<(), Error> {
    let owned = owned_target(interfaces, target)?;
    for vip in expected {
        if !owned.addresses.contains(vip) {
            return Err(Error::Unavailable);
        }
        if let Some(name) = foreign_violates(interfaces, target, *vip) {
            return Err(refusal(*vip, name));
        }
    }
    Ok(())
}

/// The VIP is refused when it appears on a foreign interface that is not an
/// active point-to-point tunnel (UP + POINTOPOINT, not loopback). A foreign
/// tunnel carrying the VIP is tolerated; the owned target is validated by
/// identity and flags beforehand. Returns the refusing interface's name, the
/// pair the note carries.
fn foreign_violates<'a>(
    interfaces: &'a Interfaces,
    target: &Target,
    vip: IpAddr,
) -> Option<&'a str> {
    interfaces
        .entries
        .values()
        .find(|interface| {
            interface.name != target.name
                && !interface.tolerated_foreign()
                && interface.addresses.contains(&vip)
        })
        .map(|interface| interface.name.as_str())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Fake, expires, fake, interfaces, interfaces_with_flags, ok, target};
    use super::*;
    use crate::helper::protocol::AddressConflict;

    fn conflict(address: &str, interface: &str) -> Error {
        Error::AddressConflict(AddressConflict {
            address: address.to_owned(),
            interface: interface.to_owned(),
        })
    }

    fn run(fake: &mut Fake, vips: &[&str]) -> Result<(), Error> {
        let vips: Vec<IpAddr> = vips.iter().map(|text| text.parse().unwrap()).collect();
        assign(
            fake,
            &target(),
            &vips,
            expires(),
            &AtomicBool::new(false),
            &mut ok(),
        )
    }

    // Mutation: skip the per-alias preflight (one preflight before the loop),
    // so a VIP that appears foreign before the second write is not refused.
    #[test]
    fn second_vip_appearing_foreign_before_its_write_is_refused_with_one_call() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("en0", 2, libc::IFF_UP as u32, &["2001:db8::10"]),
            ]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("en0", 2, libc::IFF_UP as u32, &["2001:db8::10"]),
            ]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10", "2001:db8::10"]),
            Err(conflict("2001:db8::10", "en0"))
        );
        assert_eq!(fake.calls.len(), 1);
    }

    // Sibling: a tolerated foreign tunnel (UP + POINTOPOINT) carrying the
    // pending VIP is not refused.
    #[test]
    fn second_vip_appearing_on_tolerated_foreign_before_its_write_is_allowed() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces(&[("utun6", 6, true, &["192.0.2.10"])]),
            interfaces(&[
                ("utun6", 6, true, &["192.0.2.10"]),
                ("ppp0", 9, true, &["2001:db8::10"]),
            ]),
            interfaces(&[
                ("utun6", 6, true, &["192.0.2.10", "2001:db8::10"]),
                ("ppp0", 9, true, &["2001:db8::10"]),
            ]),
        ]);
        assert_eq!(run(&mut fake, &["192.0.2.10", "2001:db8::10"]), Ok(()));
        assert_eq!(fake.calls.len(), 2);
    }

    // A pending VIP on a foreign tunnel that is down is refused.
    #[test]
    fn pending_vip_on_down_foreign_is_refused_with_one_call() {
        // Down ppp0 keeps POINTOPOINT (a property of the link) without IFF_UP.
        let down = libc::IFF_POINTOPOINT as u32;
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("ppp0", 9, down, &["2001:db8::10"]),
            ]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("ppp0", 9, down, &["2001:db8::10"]),
            ]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10", "2001:db8::10"],
                ),
                ("ppp0", 9, down, &["2001:db8::10"]),
            ]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10", "2001:db8::10"]),
            Err(conflict("2001:db8::10", "ppp0"))
        );
        assert_eq!(fake.calls.len(), 1);
    }

    // A pending VIP on a loopback interface is refused, even with POINTOPOINT.
    #[test]
    fn pending_vip_on_loopback_is_refused_with_one_call() {
        let loopback =
            libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32 | libc::IFF_LOOPBACK as u32;
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("lo0", 1, loopback, &["2001:db8::10"]),
            ]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("lo0", 1, loopback, &["2001:db8::10"]),
            ]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10", "2001:db8::10"]),
            Err(conflict("2001:db8::10", "lo0"))
        );
        assert_eq!(fake.calls.len(), 1);
    }

    // Boundary: a tolerated foreign tunnel carrying one VIP and en0
    // carrying the other are both scanned; the en0 refusal wins.
    #[test]
    fn two_vips_one_tolerated_foreign_and_one_in_en0_is_refused() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces(&[("utun6", 6, true, &["192.0.2.10"])]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                (
                    "ppp0",
                    9,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("en0", 2, libc::IFF_UP as u32, &["2001:db8::10"]),
            ]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10", "2001:db8::10"]),
            Err(conflict("2001:db8::10", "en0"))
        );
        assert_eq!(fake.calls.len(), 1);
    }

    // Same mutation: a pending VIP already present on the owned interface.
    #[test]
    fn second_vip_appearing_on_owned_before_its_write_is_refused_with_one_call() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces(&[("utun6", 6, true, &["192.0.2.10", "2001:db8::10"])]),
            interfaces(&[("utun6", 6, true, &["192.0.2.10", "2001:db8::10"])]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10", "2001:db8::10"]),
            Err(conflict("2001:db8::10", "utun6"))
        );
        assert_eq!(fake.calls.len(), 1);
    }

    // Mutation: skip the foreign scan in the post-write verify.
    #[test]
    fn written_vip_duplicated_foreign_after_the_write_is_refused() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("en0", 2, libc::IFF_UP as u32, &["192.0.2.10"]),
            ]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10"]),
            Err(conflict("192.0.2.10", "en0"))
        );
        assert_eq!(fake.calls.len(), 1);
    }

    // Sibling: a written VIP duplicated on a tolerated foreign tunnel is kept.
    #[test]
    fn written_vip_duplicated_on_tolerated_foreign_is_accepted() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces(&[
                ("utun6", 6, true, &["192.0.2.10"]),
                ("ppp0", 9, true, &["192.0.2.10"]),
            ]),
        ]);
        assert_eq!(run(&mut fake, &["192.0.2.10"]), Ok(()));
        assert_eq!(fake.calls.len(), 1);
    }

    // A written VIP duplicated on a down foreign tunnel is refused.
    #[test]
    fn written_vip_duplicated_on_down_foreign_is_refused() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                ("ppp0", 9, libc::IFF_POINTOPOINT as u32, &["192.0.2.10"]),
            ]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10"]),
            Err(conflict("192.0.2.10", "ppp0"))
        );
        assert_eq!(fake.calls.len(), 1);
    }

    // A written VIP duplicated on a loopback interface is refused.
    #[test]
    fn written_vip_duplicated_on_loopback_is_refused() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                (
                    "lo0",
                    1,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32 | libc::IFF_LOOPBACK as u32,
                    &["192.0.2.10"],
                ),
            ]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10"]),
            Err(conflict("192.0.2.10", "lo0"))
        );
        assert_eq!(fake.calls.len(), 1);
    }

    // The real incident: VIP written on the owned utun and duplicated on an
    // UP+POINTOPOINT ppp0 passes both assign and verify. (Drives the M4 kill.)
    #[test]
    fn real_case_vip_duplicated_on_tolerated_foreign_after_the_write_passes() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces(&[
                ("utun6", 6, true, &["192.0.2.10"]),
                ("ppp0", 9, true, &["192.0.2.10"]),
            ]),
        ]);
        assert_eq!(run(&mut fake, &["192.0.2.10"]), Ok(()));
        assert_eq!(fake.calls.len(), 1);
        let after = interfaces(&[
            ("utun6", 6, true, &["192.0.2.10"]),
            ("ppp0", 9, true, &["192.0.2.10"]),
        ]);
        assert_eq!(
            verify(&after, &target(), &["192.0.2.10".parse().unwrap()]),
            Ok(())
        );
    }

    // Direct verify: tolerated foreign passes, non-tolerated foreign refuses.
    #[test]
    fn verify_accepts_tolerated_foreign_and_refuses_non_tolerated() {
        let vip = "192.0.2.10".parse().unwrap();
        let tolerated = interfaces(&[
            ("utun6", 6, true, &["192.0.2.10"]),
            ("ppp0", 9, true, &["192.0.2.10"]),
        ]);
        assert_eq!(verify(&tolerated, &target(), &[vip]), Ok(()));
        let foreign = interfaces_with_flags(&[
            (
                "utun6",
                6,
                libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                &["192.0.2.10"],
            ),
            ("en0", 2, libc::IFF_UP as u32, &["192.0.2.10"]),
        ]);
        assert_eq!(
            verify(&foreign, &target(), &[vip]),
            Err(conflict("192.0.2.10", "en0"))
        );
        let down = interfaces_with_flags(&[
            (
                "utun6",
                6,
                libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                &["192.0.2.10"],
            ),
            ("ppp0", 9, libc::IFF_POINTOPOINT as u32, &["192.0.2.10"]),
        ]);
        assert_eq!(
            verify(&down, &target(), &[vip]),
            Err(conflict("192.0.2.10", "ppp0"))
        );
    }

    // The refusal pair survives only for a kernel-shaped interface name: an
    // odd name refuses as plain `Busy`, with no conflict on the wire.
    #[test]
    fn refusal_with_an_odd_interface_name_stays_plain_busy() {
        let vip = "192.0.2.10".parse().unwrap();
        for odd in ["utun 6", "utun/6", "utun6utun6utun66", "utuné"] {
            let snapshot = interfaces_with_flags(&[
                (
                    "utun6",
                    6,
                    libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32,
                    &["192.0.2.10"],
                ),
                (odd, 3, libc::IFF_UP as u32, &["192.0.2.10"]),
            ]);
            assert_eq!(
                verify(&snapshot, &target(), &[vip]),
                Err(Error::Busy),
                "{odd:?} must not carry a conflict"
            );
        }
    }

    // Mutation: drop the target flags check in the per-alias preflight.
    #[test]
    fn flags_down_between_two_writes_is_changed_without_a_second_call() {
        let mut fake = fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces(&[("utun6", 6, false, &["192.0.2.10"])]),
            interfaces(&[("utun6", 6, false, &["192.0.2.10"])]),
            interfaces(&[("utun6", 6, false, &["192.0.2.10", "2001:db8::10"])]),
        ]);
        assert_eq!(
            run(&mut fake, &["192.0.2.10", "2001:db8::10"]),
            Err(Error::Changed)
        );
        assert_eq!(fake.calls.len(), 1);

        // Flags down after the LAST write: the post-write/health verify must
        // refuse instead of accepting the snapshot on index alone.
        let mut last = super::super::tests::fake(vec![
            interfaces(&[("utun6", 6, true, &[])]),
            interfaces(&[("utun6", 6, false, &["192.0.2.10"])]),
        ]);
        assert_eq!(run(&mut last, &["192.0.2.10"]), Err(Error::Changed));
        assert_eq!(last.calls.len(), 1);
    }
}
