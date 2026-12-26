//! The production binary's local mode needs both independent authorization
//! and a private, one-boot, explicitly provisioned node.
#![cfg(unix)]
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use dn7_protocol::{
    ErrorCode,
    v1::control::{self, Accepted, ServerMessage},
};
use dn7_relay::{managed::LocalNode, ssh::Policy};
use russh::keys::{Algorithm, PrivateKey};
use serde_json::{Value, json};
use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
        net::UnixListener,
    },
    path::PathBuf,
};
use uuid::Uuid;

struct Node {
    dir: PathBuf,
    _socket: UnixListener,
    provision: Value,
    accepted: Value,
}

impl Node {
    fn new() -> Self {
        let dir = PathBuf::from("/tmp").join(format!("dn7-policy-{}", Uuid::new_v4()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let socket = UnixListener::bind(dir.join("signer.sock")).unwrap();
        fs::set_permissions(dir.join("signer.sock"), Permissions::from_mode(0o600)).unwrap();
        let mut accepted: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/downstream/accepted.json"
        )))
        .unwrap();
        let body = &mut accepted["payload"];
        body["target"]["host"] = json!("127.0.0.1");
        body["target"]["port"] = json!(2022);
        let pin = format!("SHA256:{}", STANDARD_NO_PAD.encode([19; 32]));
        body["host_key_policy"]["fingerprint"] = json!(pin);
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let instance = Uuid::new_v4().to_string();
        let relay = Uuid::new_v4().to_string();
        let provision = json!({
            "relay_id":relay,"instance_id":instance,
            "bindings":[{"device_id":body["device_id"],"identity_id":body["identity_id"],
                "device_version":1,"port":2022,"username":"tester","fingerprint":pin,
                "public_key":key.public_key().to_openssh().unwrap(),
                "budget_ref":body["budget_ref"]}]
        });
        let n = Self {
            dir,
            _socket: socket,
            provision,
            accepted,
        };
        n.write(
            "node.json",
            &json!({
                "relay_id":relay,"terminal":"127.0.0.1:17443","control":"127.0.0.1:18443",
                "admin":"127.0.0.1:19090","web_origin":"https://localhost:5173","max_sessions":8
            })
            .to_string(),
        );
        n.write("instance.id", &instance);
        for name in [
            "instance.der",
            "instance.key",
            "control-ca.der",
            "terminal.der",
            "terminal.key",
        ] {
            n.write(name, "placeholder for file policy checks");
        }
        n.write("admission.json", &n.provision.to_string());
        n
    }
    fn write(&self, name: &str, raw: &str) {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(self.dir.join(name))
            .unwrap()
            .write_all(raw.as_bytes())
            .unwrap();
    }
    fn grant(&self, field: &str, value: Value) -> Accepted {
        let mut raw = self.accepted.clone();
        if !field.is_empty() {
            raw["payload"][field] = value;
        }
        let ServerMessage::Accepted(reply) =
            control::decode_server(&serde_json::to_vec(&raw).unwrap()).unwrap()
        else {
            panic!("wrong control message")
        };
        reply.payload
    }
    fn load(&self) -> LocalNode {
        LocalNode::load(&self.dir).unwrap().1
    }
    fn refused(&self) {
        assert!(LocalNode::load(&self.dir).is_err());
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[test]
fn provisioning_is_single_boot_and_role_separated() {
    let f = Node::new();
    let node = f.load();
    node.claim().unwrap();
    assert!(node.claim().is_err());
    assert!(f.load().claim().is_err());
    f.write("api.token", "forbidden");
    f.refused();
}

#[test]
fn reject_ambiguous_ownership_links_and_readable_files() {
    let f = Node::new();
    f.load();
    let key = f.dir.join("instance.key");
    fs::set_permissions(&key, Permissions::from_mode(0o640)).unwrap();
    f.refused();
    fs::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();
    let alias = f.dir.join("alias");
    fs::hard_link(&key, &alias).unwrap();
    f.refused();
    fs::remove_file(&alias).unwrap();
    f.load();
    fs::rename(&key, &alias).unwrap();
    symlink(&alias, &key).unwrap();
    f.refused();
}

#[test]
fn reject_wrong_enrollment_duplicate_devices_and_nonlocal_origins() {
    let f = Node::new();
    let binding = f.provision["bindings"][0].clone();
    for (field, value) in [
        ("relay_id", json!(Uuid::new_v4().to_string())),
        ("instance_id", json!(Uuid::new_v4().to_string())),
        ("bindings", json!([])),
        ("bindings", json!([binding, binding])),
        ("unrecognized", json!(true)),
    ] {
        let mut bad = f.provision.clone();
        bad[field] = value;
        f.write("admission.json", &bad.to_string());
        f.refused();
    }
    for (field, value) in [
        ("port", json!(22)),
        ("port", json!(17443)),
        ("username", json!("bad name")),
        ("public_key", json!("malformed")),
        ("device_version", json!(0)),
        ("fingerprint", json!("SHA256:bad")),
        ("budget_ref", json!("")),
    ] {
        let mut bad = f.provision.clone();
        bad["bindings"][0][field] = value;
        f.write("admission.json", &bad.to_string());
        f.refused();
    }
    f.write("admission.json", &f.provision.to_string());
    f.load();
    let original = fs::read_to_string(f.dir.join("node.json")).unwrap();
    for cfg in [
        original.replace("localhost:5173", "other.invalid"),
        original.replace("127.0.0.1:17443", "192.0.2.1:17443"),
        original.replace("127.0.0.1:18443", "192.0.2.1:18443"),
    ] {
        f.write("node.json", &cfg);
        f.refused();
    }
}

#[tokio::test]
async fn refuse_mismatched_grants_before_dial_or_signer_contact() {
    let f = Node::new();
    let node = f.load();
    let valid = f.grant("", Value::Null);
    assert_eq!(
        node.destination(&valid).await.unwrap().to_string(),
        "127.0.0.1:2022"
    );
    for (field, value) in [
        ("device_id", json!(Uuid::new_v4().to_string())),
        ("identity_id", json!(Uuid::new_v4().to_string())),
        ("config_version", json!("2")),
        ("budget_ref", json!("another")),
        ("host_key_policy", json!({"kind":"unknown"})),
        (
            "host_key_policy",
            json!({"kind":"pinned","algorithm":"ssh-ed25519","fingerprint":"SHA256:other"}),
        ),
        (
            "target",
            json!({"kind":"public_ssh","host":"localhost","port":2022}),
        ),
        (
            "target",
            json!({"kind":"public_ssh","host":"127.0.0.1","port":2222}),
        ),
    ] {
        let grant = f.grant(field, value);
        assert_eq!(
            node.destination(&grant).await,
            Err(ErrorCode::AuthInvalidGrant)
        );
        assert!(matches!(
            node.identity(&grant).await,
            Err(ErrorCode::AuthInvalidGrant)
        ));
    }
    f._socket.set_nonblocking(true).unwrap();
    assert_eq!(
        f._socket.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(node.identity(&valid).await.is_ok());
    f._socket.accept().unwrap();
    let sock = f.dir.join("signer.sock");
    fs::remove_file(&sock).unwrap();
    let _replacement = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        node.identity(&valid).await,
        Err(ErrorCode::SshAuthenticationFailed)
    ));
}

#[test]
fn file_credentials_must_not_start_a_terminal_role() {
    for file in ["files.json", "transfer.json", "control.der"] {
        let n = Node::new();
        n.write(file, "forbidden mixed role");
        n.refused();
    }
}

fn simulation(n: &Node) -> Value {
    json!({"period":202612,"lifetime_ms":30000,"node_bps":30_000_000,"node_burst_bytes":937500,"forwarding_bytes":90000,
      "shares":[{"budget_ref":n.provision["bindings"][0]["budget_ref"],"allocation_id":Uuid::new_v4().to_string(),
      "priority":1,"bps":1_000_000,"burst_bytes":31250,"high_bytes":4096,"overage":{"bps":128_000,"burst_bytes":4000}}]})
}
#[tokio::test(start_paused = true)]
async fn all_clones_of_a_preprovisioned_node_observe_one_meter() {
    use dn7_relay::usage::{Direction, pacing::Traffic};
    let mut n = Node::new();
    n.provision["budget_simulation"] = simulation(&n);
    n.write("admission.json", &n.provision.to_string());
    let node = n.load();
    let reference = n.provision["bindings"][0]["budget_ref"].as_str().unwrap();
    let t = node.books().begin(reference, Uuid::new_v4()).unwrap();
    let mut reservation = t
        .schedule(Direction::Upload, Traffic::File, 65536)
        .await
        .unwrap();
    assert_eq!(reservation.bytes(), 4096);
    reservation.start().unwrap();
    reservation.confirm_all().unwrap();
    let other = node.clone().books();
    assert_eq!(other.remaining().unwrap(), Some(90000 - 4096));
    let second = other.begin(reference, Uuid::new_v4()).unwrap();
    let slice = second
        .schedule(Direction::Download, Traffic::Terminal, 32768)
        .await
        .unwrap();
    assert!(!slice.high_speed());
    assert_eq!(slice.bytes(), 4000);
    assert!(other.begin("unknown", Uuid::new_v4()).is_err());
    assert_eq!(node.books().totals().unwrap().high_speed.confirmed, 4096);
}
#[test]
fn bad_limit_configuration_never_falls_back_to_observation() {
    let n = Node::new();
    let mut root = n.provision.clone();
    for (key, value) in [
        ("lifetime_ms", json!(0)),
        ("period", json!(0)),
        ("forwarding_bytes", json!(0)),
        ("node_burst_bytes", json!(937501)),
        ("shares", json!([])),
        ("extra", json!(true)),
    ] {
        let mut profile = simulation(&n);
        profile[key] = value;
        root["budget_simulation"] = profile;
        n.write("admission.json", &root.to_string());
        n.refused();
    }
    for (key, value) in [
        ("priority", json!(4)),
        ("budget_ref", json!("other")),
        ("allocation_id", json!(Uuid::nil().to_string())),
        ("overage", json!(null)),
        ("overage", json!([128000, 4000])),
        ("burst_bytes", json!(31251)),
    ] {
        let mut profile = simulation(&n);
        profile["shares"][0][key] = value;
        root["budget_simulation"] = profile;
        n.write("admission.json", &root.to_string());
        n.refused();
    }
    for value in [json!(null), json!([]), json!(""), json!({})] {
        root["budget_simulation"] = value;
        n.write("admission.json", &root.to_string());
        n.refused();
    }
    n.write(
        "admission.json",
        &format!(
            r#"{{"budget_simulation":{},{}"#,
            simulation(&n),
            &root.to_string()[1..]
        ),
    );
    n.refused();
}

#[test]
fn managed_username_matches_the_inventory_scalar_limit_and_rejects_directional_controls() {
    let f = Node::new();
    let mut doc = f.provision.clone();
    for name in ["汉".repeat(22), "汉".repeat(64), "𠮷".repeat(64)] {
        doc["bindings"][0]["username"] = json!(name);
        f.write("admission.json", &doc.to_string());
        f.load();
    }
    for name in [
        "a".repeat(65),
        "汉".repeat(65),
        "root\u{202e}".to_owned(),
        "x\u{2066}".to_owned(),
        "x\u{a0}y".to_owned(),
        "\u{1f}x".to_owned(),
    ] {
        doc["bindings"][0]["username"] = json!(name);
        f.write("admission.json", &doc.to_string());
        f.refused();
    }
}
