//! Dedicated trust stores for the browser endpoint and the control plane.
use crate::Result;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::{fs, path::Path, sync::Arc};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn certificate(dir: &Path, name: &str) -> Result<CertificateDer<'static>> {
    Ok(CertificateDer::from(fs::read(
        dir.join(format!("{name}.der")),
    )?))
}
fn key(dir: &Path, name: &str) -> Result<PrivateKeyDer<'static>> {
    let data = fs::read(dir.join(format!("{name}.key")))?;
    Ok(PrivatePkcs8KeyDer::from(data).into())
}
fn roots(dir: &Path, ca: &str) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.add(certificate(dir, ca)?)?;
    Ok(store)
}

pub fn server(dir: &Path, identity: &str, client_ca: Option<&str>) -> Result<TlsAcceptor> {
    let builder = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?;
    let auth = match client_ca {
        Some(ca) => builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots(dir, ca)?),
                Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            )
            .build()?,
        ),
        None => builder.with_no_client_auth(),
    };
    let mut config =
        auth.with_single_cert(vec![certificate(dir, identity)?], key(dir, identity)?)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}
pub fn client(dir: &Path, ca: &str, identity: Option<&str>) -> Result<TlsConnector> {
    let builder = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots(dir, ca)?);
    let mut config = match identity {
        Some(id) => builder.with_client_auth_cert(vec![certificate(dir, id)?], key(dir, id)?)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}
pub struct Identity {
    pub terminal: TlsAcceptor,
    pub control: TlsConnector,
}
impl Identity {
    pub fn load(dir: &Path) -> Result<Self> {
        Ok(Self {
            terminal: server(dir, "terminal", None)?,
            control: client(dir, "control-ca", Some("instance"))?,
        })
    }
}
