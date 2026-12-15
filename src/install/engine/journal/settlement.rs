use super::*;
impl Journal {
    pub fn settle(&self, tree: &Tree, after: bool) -> Result<bool, Error> {
        self.verify(tree, after)?;
        image::atomic(
            tree,
            &self.root.join("settled"),
            &Image::new(
                if after {
                    b"after\n".to_vec()
                } else {
                    b"before\n".to_vec()
                },
                0o600,
            ),
        )?;
        let retired = tree.state.join(RETIRED);
        if fs::symlink_metadata(&retired).is_ok() {
            return Err(Error::RecoveryRequired);
        }
        fs::rename(&self.root, &retired).map_err(|_| Error::RecoveryRequired)?;
        tree.sync(&tree.state)?;
        Ok(Self::collect(tree).is_err())
    }
    /// Inspect the receipt recovery will retain without changing journal or live images.
    pub fn recovery_receipt(tree: &Tree) -> Result<Option<Receipt>, Error> {
        if !Self::pending(tree)? {
            return Receipt::load(tree);
        }
        let journal = Self::load(tree, tree.state.join(ACTIVE))?;
        if journal.disposition(tree)? == Some(true) {
            return Receipt::load(tree);
        }
        let Some((index, entry)) = journal
            .entries
            .iter()
            .enumerate()
            .find(|(_, entry)| entry.key == "receipt")
        else {
            return Receipt::load(tree);
        };
        let current = image::snapshot(tree, "receipt")?;
        if image::same(current.as_ref(), entry.before.as_ref()) {
            return Receipt::from_image(tree, current);
        }
        let before = journal.before(tree, index, entry)?;
        if !image::same(before.as_ref(), entry.before.as_ref()) {
            return Err(Error::RecoveryRequired);
        }
        Receipt::from_image(tree, before)
    }
    pub fn recover(tree: &Tree) -> Result<(), Error> {
        Self::collect(tree)?;
        if !Self::pending(tree)? {
            return Ok(());
        }
        let journal = Self::load(tree, tree.state.join(ACTIVE))?;
        match journal.disposition(tree)? {
            Some(after) => {
                journal.verify(tree, after)?;
                journal.settle(tree, after)?;
            }
            None => {
                journal.rollback(tree)?;
                journal.settle(tree, false)?;
            }
        }
        Ok(())
    }
    fn disposition(&self, tree: &Tree) -> Result<Option<bool>, Error> {
        let path = self.root.join("settled");
        match fs::symlink_metadata(&path) {
            Ok(_) => match payload::files::read(&path, tree.owner, 16)?.as_slice() {
                b"after\n" => Ok(Some(true)),
                b"before\n" => Ok(Some(false)),
                _ => Err(Error::RecoveryRequired),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Error::RecoveryRequired),
        }
    }
    pub fn collect(tree: &Tree) -> Result<(), Error> {
        let root = tree.state.join(RETIRED);
        match fs::symlink_metadata(&root) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(Error::RecoveryRequired),
        }
        payload::files::directory(&root, tree.owner, true).map_err(|_| Error::RecoveryRequired)?;
        if fs::symlink_metadata(root.join("manifest.json")).is_err() {
            let names = fs::read_dir(&root)
                .map_err(|_| Error::RecoveryRequired)?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Error::RecoveryRequired)?;
            if names.len() == 1 && names[0] == "settled" {
                let marker = payload::files::read(&root.join("settled"), tree.owner, 16)?;
                if marker != b"after\n" && marker != b"before\n" {
                    return Err(Error::RecoveryRequired);
                }
                fs::remove_file(root.join("settled")).map_err(|_| Error::RecoveryRequired)?;
            } else if !names.is_empty() {
                return Err(Error::RecoveryRequired);
            }
            fs::remove_dir(&root).map_err(|_| Error::RecoveryRequired)?;
            return tree.sync(&tree.state);
        }
        let journal = Self::load(tree, root)?;
        let after = journal.disposition(tree)?.ok_or(Error::RecoveryRequired)?;
        if after && !journal.pruned_users.is_empty() {
            // Receipt and policy removal are committed. Delete data before
            // dropping the durable list so interrupted collection can retry.
            journal.verify(tree, true)?;
            let receipt = Receipt::load(tree)?.ok_or(Error::RecoveryRequired)?;
            if journal
                .pruned_users
                .iter()
                .any(|uid| receipt.users.contains_key(uid))
            {
                return Err(Error::RecoveryRequired);
            }
            for &uid in &journal.pruned_users {
                if let Some(path) = tree.pruned_user_path(uid)? {
                    fs::remove_dir_all(&path).map_err(|_| Error::RecoveryRequired)?;
                }
            }
            if let Some(users) = tree.users_directory()? {
                tree.sync(&users)?;
            }
        }
        for (index, e) in journal.entries.iter().enumerate() {
            if e.before.is_some() {
                match fs::remove_file(journal.root.join(backup(index))) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(Error::RecoveryRequired),
                }
            }
        }
        fs::remove_file(journal.root.join("manifest.json")).map_err(|_| Error::RecoveryRequired)?;
        fs::remove_file(journal.root.join("settled")).map_err(|_| Error::RecoveryRequired)?;
        fs::remove_dir(&journal.root).map_err(|_| Error::RecoveryRequired)?;
        tree.sync(&tree.state)
    }
}
