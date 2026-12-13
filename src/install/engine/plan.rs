use super::*;
pub(super) struct Plan {
    pub wanted: BTreeMap<String, Option<Image>>,
    pub before: BTreeMap<String, Option<Stamp>>,
    pub result: Receipt,
    pub receipt_last: bool,
    pub pruned_users: BTreeSet<u32>,
}
impl Plan {
    pub fn activate(
        tree: &Tree,
        old: Option<&Receipt>,
        payload: &Payload,
        pruned: BTreeSet<u32>,
    ) -> Result<Self, Error> {
        if payload.owner() != tree.owner {
            return Err(Error::PermissionDenied);
        }
        if let Some(old) = old
            && !pruned.is_empty()
            && old.users.len() == pruned.len()
        {
            let mut result = old.clone();
            result.users.clear();
            result.files.clear();
            return Self::finish(tree, Some(old), BTreeMap::new(), result, pruned);
        }
        let data = payload.materialize()?;
        let mut wanted = BTreeMap::new();
        let mut files = BTreeMap::new();
        for (name, bytes) in &data {
            let key = if let Some(name) = name.strip_prefix("runtime/") {
                format!("runtime/{}/{name}", payload.summary().app_version)
            } else {
                name.clone()
            };
            tree.resolve(&key)?;
            let image = Image::new(bytes.clone(), tree::mode(&key));
            files.insert(key.clone(), image.stamp.clone());
            wanted.insert(key, Some(image));
        }
        let mut users = old
            .map(|r| r.users.keys().copied().collect::<BTreeSet<_>>())
            .unwrap_or_default();
        users.retain(|uid| !pruned.contains(uid));
        if users.len() > 64 {
            return Err(Error::Integrity);
        }
        let mut result = Receipt {
            format: 1,
            app_version: payload.summary().app_version.clone(),
            build: payload.summary().id.clone(),
            files,
            users: BTreeMap::new(),
        };
        Self::policies(&mut result, users, &mut wanted)?;
        Self::finish(tree, old, wanted, result, pruned)
    }
    pub fn enroll(
        tree: &Tree,
        old: &Receipt,
        uid: u32,
        pruned: BTreeSet<u32>,
    ) -> Result<Self, Error> {
        if old.users.contains_key(&uid) {
            return Err(Error::AlreadyEnrolled);
        }
        if pruned.contains(&uid) {
            return Err(Error::InvalidManifest);
        }
        if old.users.len() - pruned.len() >= 64 {
            return Err(Error::Integrity);
        }
        let mut result = old.clone();
        result.users.retain(|uid, _| !pruned.contains(uid));
        let mut wanted = BTreeMap::new();
        for key in old.files.keys() {
            wanted.insert(key.clone(), image::snapshot(tree, key)?);
        }
        Self::policies(
            &mut result,
            old.users
                .keys()
                .copied()
                .filter(|uid| !pruned.contains(uid))
                .chain(std::iter::once(uid)),
            &mut wanted,
        )?;
        let mut plan = Self::finish(tree, Some(old), wanted, result, pruned)?;
        // The enrollment rule has its own canonical check and is unchanged.
        plan.wanted.remove("policy/enroll");
        plan.receipt_last = true;
        Ok(plan)
    }
    fn policies(
        result: &mut Receipt,
        users: impl IntoIterator<Item = u32>,
        wanted: &mut BTreeMap<String, Option<Image>>,
    ) -> Result<(), Error> {
        for uid in users {
            let key = format!("policy/{uid}");
            let bytes = policy::sudoers(
                uid,
                &result.files["adapters/helper"].hash,
                &result.files["adapters/installer"].hash,
            )?
            .into_bytes();
            let image = Image::new(bytes, 0o440);
            result.users.insert(uid, image.stamp.hash.clone());
            wanted.insert(key, Some(image));
        }
        Ok(())
    }
    pub fn remove(
        tree: &Tree,
        old: &Receipt,
        uid: u32,
        pruned: BTreeSet<u32>,
    ) -> Result<Self, Error> {
        policy::account(uid)?;
        let mut result = old.clone();
        result.users.remove(&uid);
        result.users.retain(|uid, _| !pruned.contains(uid));
        if !old.users.is_empty() && result.users.is_empty() {
            result.files.clear();
        }
        let mut wanted = BTreeMap::new();
        for key in result.expected().keys() {
            wanted.insert(key.clone(), image::snapshot(tree, key)?);
        }
        let mut plan = Self::finish(tree, Some(old), wanted, result, pruned)?;
        // Removing policy entries leaves the remaining accounts' unchanged
        // policies available throughout the transaction.
        plan.wanted.retain(|key, next| {
            plan.before[key].as_ref() != next.as_ref().map(|image| &image.stamp)
        });
        Ok(plan)
    }
    fn finish(
        tree: &Tree,
        old: Option<&Receipt>,
        mut wanted: BTreeMap<String, Option<Image>>,
        result: Receipt,
        pruned_users: BTreeSet<u32>,
    ) -> Result<Self, Error> {
        let expected = old.map(Receipt::expected).unwrap_or_default();
        for key in expected.keys() {
            wanted.entry(key.clone()).or_insert(None);
        }
        wanted.insert("receipt".into(), Some(result.image()?));
        let mut changed = false;
        let mut before = BTreeMap::new();
        let receipt_before = old.map(Receipt::image).transpose()?;
        for (key, next) in &wanted {
            let current = image::snapshot(tree, key)?;
            if !image::same(
                current.as_ref(),
                if key == "receipt" {
                    receipt_before.as_ref().map(|i| &i.stamp)
                } else {
                    expected.get(key)
                },
            ) {
                return Err(Error::Conflict);
            }
            if !image::same(current.as_ref(), next.as_ref().map(|i| &i.stamp)) {
                changed = true;
            }
            before.insert(key.clone(), current.map(|i| i.stamp));
        }
        if !changed {
            wanted.clear();
        } else {
            wanted.retain(|key, next| {
                key.starts_with("policy/")
                    || before[key].as_ref() != next.as_ref().map(|i| &i.stamp)
            });
        }
        if wanted.len() > 256 {
            return Err(Error::Integrity);
        }
        Ok(Self {
            wanted,
            before,
            result,
            receipt_last: false,
            pruned_users,
        })
    }
}
