//! For any sequence of failures and stops, the target holds one whole app.
use super::{super::Reason, fixture::*};
use crate::{test_support::write_script, update::Version};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tear_pbt::{gens, prop_assert_eq, property};

/// The stand-in for hdiutil opens anything.
const IMAGE: &[u8] = b"an image";

#[derive(Clone, Copy, Debug)]
enum Trouble {
    None,
    /// The signature refuses this question.
    Refuse(usize),
    /// The user stops during this question.
    Stop(usize),
    /// The copy ends halfway.
    Copy,
}

#[derive(Clone, Copy, Debug)]
enum End {
    /// The app closes before the swap.
    Leave,
    Undo,
    Finish,
    /// It crashes after the swap.
    Crash,
}

fn trouble() -> gens::Gen<Trouble> {
    gens::u16_range(0..=11).map(|choice| match choice {
        0..=3 => Trouble::None,
        4..=7 => Trouble::Refuse(usize::from(choice) - 4),
        8..=10 => Trouble::Stop(usize::from(choice) - 8),
        _ => Trouble::Copy,
    })
}

fn end() -> gens::Gen<End> {
    gens::u16_range(0..=3).map(|choice| match choice {
        0 => End::Leave,
        1 => End::Undo,
        2 => End::Finish,
        _ => End::Crash,
    })
}

#[tear_pbt::test]
fn tear_the_target_always_holds_a_whole_app() {
    let runs = gens::vec(gens::tuple((trouble(), end())), 1..=4);
    property(runs, |_, runs| {
        let site = Site::bytes(IMAGE);
        let desk = Desk::new(&site, Fake::new(|_, _| true));
        let package = package_of(NEW, IMAGE);
        let hdiutil = quick_hdiutil(&desk.folder);
        let halfway = desk.folder.path("ditto");
        write_script(
            &halfway,
            "#!/bin/sh\n/usr/bin/ditto \"$@\"\n/bin/rm \"$2/Contents/Info.plist\"\nexit 1\n",
        );
        let app = desk.app();
        let mut expected = OLD;
        for (trouble, end) in runs {
            // Each run is a new start of the app.
            let stop = Arc::new(AtomicBool::new(false));
            let (setter, target, mut count) = (stop.clone(), app.clone(), 0);
            let before = expected;
            let signature = Fake::new(move |_, _: &Path| {
                // Whole also in the middle of the work.
                assert_eq!(whole(&target), before);
                let now = count;
                count += 1;
                if matches!(trouble, Trouble::Stop(at) if at == now) {
                    setter.store(true, Ordering::Release);
                }
                !matches!(trouble, Trouble::Refuse(at) if at == now)
            });
            let mut installer = installer(&desk.folder, &site, signature);
            installer.hdiutil = hdiutil.clone();
            installer.clean(Version::parse(NEW));
            if matches!(trouble, Trouble::Copy) {
                installer.ditto = halfway.clone();
            }
            let prepared = installer.prepare(&package, &mut |_| {}, &stop);
            let reason = match trouble {
                // The fourth question belongs to the installation.
                Trouble::None | Trouble::Refuse(3) => None,
                Trouble::Refuse(_) => Some(Reason::Untrusted),
                Trouble::Stop(_) => Some(Reason::Stopped),
                Trouble::Copy => Some(Reason::Install),
            };
            prop_assert_eq!(prepared.as_ref().err().copied(), reason);
            if let Ok(prepared) = prepared {
                match end {
                    End::Leave => drop(prepared),
                    _ if matches!(trouble, Trouble::Refuse(3)) => {
                        let refused = prepared.install().map(|_| ()).err();
                        prop_assert_eq!(refused, Some(Reason::Untrusted));
                    }
                    End::Undo => {
                        let installed = prepared.install().unwrap();
                        prop_assert_eq!(whole(&app), NEW);
                        installed.undo().unwrap();
                    }
                    End::Finish => {
                        prepared.install().unwrap().finish().unwrap();
                        expected = NEW;
                    }
                    End::Crash => {
                        drop(prepared.install().unwrap());
                        expected = NEW;
                    }
                }
            }
            prop_assert_eq!(whole(&app), expected);
        }
        // The stand-in remembers an image until it is detached.
        prop_assert_eq!(desk.folder.path("state").exists(), false);
    })
    .slow_case_ms(None)
    .total_generation_timeout_ms(None)
    .runs(8)
    .check();
}
