//! Read a closed set of per-role credentials before claiming an instance.
use crate::{
    Result,
    tls::validity::{Role, Window},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use std::{
    collections::HashSet,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
// Pinning and WebPKI authentication are mandatory. The client label is an
// additional provisioning check, so swapping two valid files fails at boot.
pub(crate) fn check_label(leaf: &CertificateDer<'_>, expected: &str) -> Result<()> {
    let (_, certificate) = x509_parser::parse_x509_certificate(leaf)?;
    let mut names = certificate.subject().iter_common_name();
    if names.next().and_then(|name| name.as_str().ok()) != Some(expected) || names.next().is_some()
    {
        return Err("unexpected private client label".into());
    }
    Ok(())
}

const MAX_FILE: u64 = 256 * 1024;
pub(crate) struct Directory<'a> {
    path: &'a Path,
    owner: u32,
    names: HashSet<String>,
    public_keys: HashSet<Vec<u8>>,
}
impl<'a> Directory<'a> {
    pub(crate) fn open(path: &'a Path) -> Result<Self> {
        let meta = path.symlink_metadata()?;
        let owner = nix::unistd::geteuid().as_raw();
        if !meta.is_dir() || owner == 0 || meta.uid() != owner || meta.mode() & 0o077 != 0 {
            return Err("private role directory required".into());
        }
        Ok(Self {
            path,
            owner,
            names: HashSet::new(),
            public_keys: HashSet::new(),
        })
    }
    pub(crate) fn bytes(&mut self, name: &str) -> Result<Vec<u8>> {
        if !self.names.insert(name.into()) || name.contains('/') || name.starts_with('.') {
            return Err("unexpected role material".into());
        }
        let reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(self.path.join(name))?;
        let meta = reader.metadata()?;
        if !meta.is_file()
            || meta.uid() != self.owner
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
            || !(1..=MAX_FILE).contains(&meta.len())
        {
            return Err("invalid private role material".into());
        }
        let mut data = Vec::new();
        reader.take(MAX_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 != meta.len() {
            return Err("changed private material".into());
        }
        Ok(data)
    }
    pub(crate) fn cert(
        &mut self,
        name: &str,
        role: Role,
    ) -> Result<(CertificateDer<'static>, Window)> {
        let bytes = self.bytes(name)?;
        let (window, key) = Window::read(&bytes, role)?;
        if !self.public_keys.insert(key) {
            return Err("role key reuse".into());
        }
        Ok((CertificateDer::from(bytes), window))
    }
    pub(crate) fn store(&mut self, name: &str) -> Result<(RootCertStore, Window)> {
        let (cert, window) = self.cert(name, Role::Root)?;
        let mut ca = RootCertStore::empty();
        ca.add(cert)?;
        Ok((ca, window))
    }
    pub(crate) fn key(&mut self, name: &str) -> Result<PrivateKeyDer<'static>> {
        Ok(PrivatePkcs8KeyDer::from(self.bytes(name)?).into())
    }
    /// Sharing a public key would let the corresponding private key cross
    /// the boundary between business and metering roles, even with new DER.
    pub(crate) fn forbid_keys(&self, other: &Path, files: &[&str]) -> Result<()> {
        let mut role = Directory::open(other)?;
        for name in files {
            let bytes = role.bytes(name)?;
            let (left, cert) = x509_parser::parse_x509_certificate(&bytes)?;
            if !left.is_empty() || self.public_keys.contains(cert.public_key().raw) {
                return Err("shared or ambiguous role key".into());
            }
        }
        Ok(())
    }
    pub(crate) fn check(self) -> Result<()> {
        for item in fs::read_dir(self.path)? {
            let name = item?.file_name();
            if !name.to_str().is_some_and(|s| self.names.contains(s)) {
                return Err("mixed or already claimed role".into());
            }
        }
        Ok(())
    }
}
