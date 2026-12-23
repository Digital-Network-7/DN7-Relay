//! Static file admission is independent of interactive terminal authority.
use super::{
    Arc, Deserialize, DeviceId, Entry, HashMap, Ipv4Addr, LocalNode, ObservedKey, Path, Result,
    Settings, SocketAddr, fs,
};
use crate::ssh::{self, Authenticated};
use dn7_protocol::{
    transfer::{
        enrollment::Binding as Enrollment,
        v1::{Grant, Operation},
    },
    types::ByteCount,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roots {
    #[serde(deserialize_with = "crate::config::objects")]
    bindings: Vec<Scope>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    device_id: DeviceId,
    identity_version: u64,
    root_ref: String,
    root: String,
    operations: Vec<Operation>,
    max_bytes: ByteCount,
}

fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

impl Scope {
    fn valid(&self) -> bool {
        (1..=9_007_199_254_740_991).contains(&self.identity_version)
            && valid_token(&self.root_ref)
            && crate::files::sftp::valid_root(&self.root)
            && (1..=3).contains(&self.operations.len())
            && self
                .operations
                .iter()
                .enumerate()
                .all(|(i, op)| !self.operations[..i].contains(op))
    }
    fn enrolled(&self, settings: &Settings, instance: &str, entry: &Entry) -> bool {
        let b = &entry.binding;
        if !valid_token(&b.budget_ref) {
            return false;
        }
        let approval = Enrollment {
            relay_id: settings.relay_id,
            instance_id: instance,
            data: settings.terminal,
            control: settings.control,
            origin: &settings.web_origin,
            device_id: b.device_id,
            device_version: b.device_version,
            identity_id: b.identity_id,
            identity_version: self.identity_version,
            host: "127.0.0.1",
            port: b.port.get(),
            username: &b.username,
            kind: "private_key",
            algorithm: "ssh-ed25519",
            fingerprint: &b.fingerprint,
            budget_ref: &b.budget_ref,
            operations: &self.operations,
            max_bytes: self.max_bytes,
        };
        approval
            .reference(&self.root, &b.public_key)
            .is_ok_and(|s| s == self.root_ref)
    }
    fn permits(&self, grant: &Grant, entry: &Entry) -> bool {
        let b = &entry.binding;
        self.device_id == grant.device_id
            && b.device_id == grant.device_id
            && b.device_version == grant.device_version.get()
            && b.identity_id == grant.identity_id
            && b.budget_ref == grant.budget_ref
            && self.identity_version == grant.identity_version.get()
            && self.root_ref == grant.root_ref
            && grant.max_bytes <= self.max_bytes
            && self.operations.contains(&grant.operation)
    }
}

#[derive(Clone)]
pub(crate) struct FileNode {
    pub(crate) node: LocalNode,
    scopes: Arc<HashMap<DeviceId, Scope>>,
}

pub(crate) struct Bound<'a> {
    node: &'a LocalNode,
    entry: &'a Entry,
    pub(crate) root: &'a str,
}

impl Bound<'_> {
    pub(crate) async fn connect(&self) -> Result<Authenticated> {
        let b = &self.entry.binding;
        let key = ObservedKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint: b.fingerprint.clone(),
        };
        ssh::authenticate(
            SocketAddr::from((Ipv4Addr::LOCALHOST, b.port.get())),
            Some(key),
            self.node.login(self.entry),
            |_| async {},
        )
        .await
        .map_err(|_| "file authentication failed".into())
    }
}

impl FileNode {
    pub(crate) fn load(dir: &Path, metered: bool) -> Result<(Settings, Self)> {
        let (settings, node) = LocalNode::load_role(dir, true, metered)?;
        let roots: Roots = crate::config::object(&fs::read(dir.join("files.json"))?)?;
        if roots.bindings.len() != node.entries.len() {
            return Err("missing file scope".into());
        }
        let instance = node.instance.to_string();
        let mut scopes = HashMap::new();
        for scope in roots.bindings {
            if !scope.valid()
                || node
                    .entries
                    .get(&scope.device_id)
                    .is_none_or(|e| !scope.enrolled(&settings, &instance, e))
                || scopes.insert(scope.device_id, scope).is_some()
            {
                return Err("invalid file scope".into());
            }
        }
        Ok((
            settings,
            Self {
                node,
                scopes: Arc::new(scopes),
            },
        ))
    }
    pub(crate) fn bind(&self, grant: &Grant) -> Option<Bound<'_>> {
        let entry = self.node.entries.get(&grant.device_id)?;
        let scope = self.scopes.get(&grant.device_id)?;
        scope.permits(grant, entry).then_some(Bound {
            node: &self.node,
            entry,
            root: &scope.root,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dn7_protocol::transfer::v1::{self as wire, Body, Direction};
    use russh::keys::{Algorithm, PrivateKey};
    use serde_json::json;
    use uuid::Uuid;
    fn example() -> (Grant, Entry, Scope) {
        let Body::Granted(g) = wire::decode_control(
            Direction::Down,
            include_bytes!(concat!(
                env!("DN7_CORE"),
                "/contracts/transfer/v1/fixtures/valid/down.granted.json"
            )),
        )
        .unwrap()
        .body
        else {
            panic!("expected grant")
        };
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let entry=Entry{
            public:Arc::new(key.public_key().clone()),
            binding:serde_json::from_value(json!({"device_id":g.device_id,"identity_id":g.identity_id,
                "device_version":g.device_version.get(),"port":2002,"username":"sandbox",
                "fingerprint":"fixed","public_key":key.public_key().to_openssh().unwrap(),"budget_ref":g.budget_ref})).unwrap(),
        };
        let scope = Scope {
            device_id: g.device_id,
            identity_version: g.identity_version.get(),
            root_ref: g.root_ref.clone(),
            root: "/approved".into(),
            operations: vec![Operation::Upload],
            max_bytes: g.max_bytes,
        };
        (g, entry, scope)
    }
    #[test]
    fn file_admission_rejects_every_unapproved_binding() {
        let (g, entry, scope) = example();
        assert!(scope.valid() && scope.permits(&g, &entry));
        let mut wrong = Vec::new();
        let mut bad = g.clone();
        bad.device_id = Uuid::new_v4().try_into().unwrap();
        wrong.push(bad);
        let mut bad = g.clone();
        bad.identity_id = Uuid::new_v4().try_into().unwrap();
        wrong.push(bad);
        let mut bad = g.clone();
        bad.device_version = dn7_protocol::types::SequenceNumber::new(2);
        wrong.push(bad);
        let mut bad = g.clone();
        bad.identity_version = dn7_protocol::types::SequenceNumber::new(8);
        wrong.push(bad);
        let mut bad = g.clone();
        bad.budget_ref.push('a');
        wrong.push(bad);
        let mut bad = g.clone();
        bad.root_ref.push('a');
        wrong.push(bad);
        let mut bad = g.clone();
        bad.operation = Operation::Download;
        wrong.push(bad);
        let mut bad = g;
        bad.max_bytes = ByteCount::new(bad.max_bytes.get() + 1);
        wrong.push(bad);
        for changed in wrong {
            assert!(!scope.permits(&changed, &entry))
        }
    }
    #[test]
    fn ambiguous_policy_is_rejected_at_startup() {
        let (_, _, mut s) = example();
        for root in [
            "",
            "relative",
            "/dir//child",
            "/dir/./child",
            "/dir/../child",
            "/dir/",
            "/dir\0",
            "/dir\n",
        ] {
            s.root = root.into();
            assert!(!s.valid())
        }
        s.root = "/".into();
        assert!(s.valid());
        s.operations = vec![];
        assert!(!s.valid());
        s.operations = vec![Operation::List, Operation::List];
        assert!(!s.valid());
        s.operations = vec![Operation::List, Operation::Upload, Operation::Download];
        assert!(s.valid());
        s.identity_version = 0;
        assert!(!s.valid());
        s.identity_version = 1;
        for token in ["", ".", "..", "a/b", "a b", "\0"] {
            s.root_ref = token.into();
            assert!(!s.valid());
        }
    }
}
