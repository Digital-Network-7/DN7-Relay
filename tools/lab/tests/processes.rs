//! Exercise three independent processes on private, kernel-chosen ports.
use dn7_relay::config::Settings;
use dn7_relay_lab::setup;
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Output},
    time::{Duration, Instant},
};
use uuid::Uuid;

struct Sandbox {
    dir: PathBuf,
    children: Vec<Child>,
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        for task in &mut self.children {
            let _ = task.kill();
            let _ = task.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn ready(addr: SocketAddr) -> bool {
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) else {
        return false;
    };
    s.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    s.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).is_ok() && buf.starts_with("HTTP/1.1 200")
}
fn smoke(lab: &Sandbox) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lab-smoke"))
        .arg(&lab.dir)
        .output()
        .unwrap()
}

#[test]
fn separate_authority_relay_and_browser_simulator() {
    let mut lab = Sandbox {
        dir: std::env::temp_dir().join(format!("dn7-lab-{}", Uuid::new_v4())),
        children: vec![],
    };
    let sockets: [TcpListener; 4] =
        std::array::from_fn(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let ports = sockets.each_ref().map(|l| l.local_addr().unwrap().port());
    setup::init(&lab.dir, ports).unwrap();
    let settings = Settings::read(&lab.dir).unwrap();
    drop(sockets);
    for app in [
        env!("CARGO_BIN_EXE_lab-authority"),
        env!("CARGO_BIN_EXE_lab-relay"),
    ] {
        lab.children
            .push(Command::new(app).arg(&lab.dir).spawn().unwrap());
    }
    let end = Instant::now() + Duration::from_secs(10);
    while !ready(settings.admin) {
        assert!(Instant::now() < end, "lab readiness timeout");
        for task in &mut lab.children {
            assert!(task.try_wait().unwrap().is_none())
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let out = smoke(&lab);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        [
            "session.ready 137x43 window=262144",
            "session.closed revoked"
        ]
    );
    assert!(out.stderr.is_empty());
    assert!(ready(settings.admin));
    let _ = lab.children[1].kill();
    lab.children[1].wait().unwrap();
    lab.children.push(
        Command::new(env!("CARGO_BIN_EXE_lab-relay"))
            .arg(&lab.dir)
            .spawn()
            .unwrap(),
    );
    let duplicate = lab.children.last_mut().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = duplicate.try_wait().unwrap() {
            assert!(!status.success(), "cannot reuse a boot identity");
            break;
        }
        assert!(Instant::now() < deadline, "duplicate relay failed to exit");
        std::thread::sleep(Duration::from_millis(25));
    }
}
