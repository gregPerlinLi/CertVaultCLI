//! Fictional data for the prototype.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Live,
    Expiring,
    Expired,
    Disabled,
}

#[derive(Clone, Debug)]
pub struct Ca {
    pub uuid: String,
    pub name: String,
    pub parent: Option<usize>,
    pub algorithm: &'static str,
    pub days: i64,
    pub validity: i64,
    pub available: bool,
}

#[derive(Clone, Debug)]
pub struct Cert {
    pub uuid: String,
    pub name: String,
    pub comment: String,
    pub ca: usize,
    pub algorithm: String,
    pub sans: Vec<String>,
    pub days: i64,
    pub validity: i64,
}

fn phase(days: i64) -> Phase {
    match days {
        d if d < 0 => Phase::Expired,
        d if d <= 30 => Phase::Expiring,
        _ => Phase::Live,
    }
}

impl Ca {
    pub fn phase(&self) -> Phase {
        if self.available { phase(self.days) } else { Phase::Disabled }
    }
}

impl Cert {
    pub fn phase(&self) -> Phase {
        phase(self.days)
    }

    /// Share of the validity that is left, 0..1
    pub fn life(&self) -> f32 {
        (self.days as f32 / self.validity.max(1) as f32).clamp(0.0, 1.0)
    }
}

/// Deterministic 0..1 noise, places stars like the web UI does
pub fn noise(s: &str, salt: u32) -> f32 {
    let mut h = 2166136261u32 ^ salt;
    for b in s.bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    h ^= h >> 15;
    h = h.wrapping_mul(0x2c1b3c6d);
    h ^= h >> 12;
    (h % 10000) as f32 / 10000.0
}

pub fn uuid(seed: &str) -> String {
    let part = |salt: u32| (noise(seed, salt) * 9999.0) as u32 * 6 + 4096;
    format!(
        "{:04x}{:04x}-{:04x}-4{:03x}-a{:03x}-{:04x}{:04x}{:04x}",
        part(1),
        part(2),
        part(3),
        part(4) & 0xfff,
        part(5) & 0xfff,
        part(6),
        part(7),
        part(8)
    )
}

pub fn cas() -> Vec<Ca> {
    [
        ("Example Root CA", None, "RSA 4096", 3120, 3650, true),
        ("Lab Root CA", None, "EC P-384", 2210, 3650, true),
        ("Server Intermediate", Some(0), "RSA 3072", 1204, 1825, true),
        ("Office Intermediate", Some(0), "EC P-384", 24, 1095, true),
        ("Web Issuing CA", Some(2), "EC P-384", 688, 730, true),
        ("Internal Services CA", Some(2), "RSA 3072", 540, 730, true),
        ("Device Issuing CA", Some(1), "Ed25519", 402, 730, true),
        ("Legacy Issuing CA", Some(3), "RSA 2048", 95, 730, false),
    ]
    .into_iter()
    .map(|(name, parent, algorithm, days, validity, available)| Ca {
        uuid: uuid(name),
        name: name.into(),
        parent,
        algorithm,
        days,
        validity,
        available,
    })
    .collect()
}

pub fn certs() -> Vec<Cert> {
    [
        ("www.example.com", "Public website", 4, "EC P-256", 6, 90),
        ("api.example.com", "API gateway", 4, "EC P-256", 74, 90),
        ("shop.example.com", "Web shop", 4, "RSA 2048", 19, 365),
        ("cdn.example.com", "Static files", 4, "EC P-256", 61, 90),
        ("status.example.com", "Status page", 4, "Ed25519", 83, 90),
        ("docs.example.com", "Documentation", 4, "EC P-256", 212, 365),
        ("git.corp.example", "Git server", 5, "RSA 3072", 288, 365),
        ("mail.corp.example", "Mail server", 5, "RSA 3072", 27, 365),
        ("vpn.corp.example", "VPN gateway", 5, "EC P-384", 141, 365),
        ("grafana.corp.example", "Monitoring", 5, "EC P-256", 330, 365),
        ("ldap.corp.example", "Directory", 5, "RSA 2048", 176, 365),
        ("db-01.corp.example", "Primary database", 5, "EC P-384", 52, 180),
        ("registry.corp.example", "Container registry", 5, "EC P-256", 118, 180),
        ("sensor-07.lab.example", "Temperature sensor", 6, "Ed25519", 340, 365),
        ("camera-02.lab.example", "Entrance camera", 6, "Ed25519", 201, 365),
        ("printer.lab.example", "Label printer", 6, "EC P-256", 88, 365),
        ("wiki.old.example", "Old wiki", 7, "RSA 2048", -12, 365),
        ("intranet.old.example", "Old intranet", 7, "RSA 2048", 43, 365),
    ]
    .into_iter()
    .map(|(name, comment, ca, algorithm, days, validity)| Cert {
        uuid: uuid(name),
        name: name.into(),
        comment: comment.into(),
        ca,
        algorithm: algorithm.into(),
        sans: vec![name.into(), format!("{}.internal.example", name.split('.').next().unwrap_or(name))],
        days,
        validity,
    })
    .collect()
}

/// (English, Chinese, target, minutes ago, client)
pub const ACTIVITY: &[(&str, &str, &str, u32, &str)] = &[
    ("Renewed certificate", "续期证书", "api.example.com", 12, "CLI"),
    ("Exported private key", "导出私钥", "git.corp.example", 47, "CLI"),
    ("Issued certificate", "签发证书", "status.example.com", 95, "WEB"),
    ("Signed in", "登录", "workstation.example", 130, "CLI"),
    ("Changed comment", "修改备注", "db-01.corp.example", 610, "WEB"),
    ("Disabled CA", "停用 CA", "Legacy Issuing CA", 1500, "WEB"),
    ("Revoked certificate", "吊销证书", "test.lab.example", 2900, "API"),
    ("Bound user to CA", "绑定用户", "Device Issuing CA", 4400, "WEB"),
];
