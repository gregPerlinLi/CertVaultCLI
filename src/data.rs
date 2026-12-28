//! What the interface shows, loaded from the server in one go.

use time::OffsetDateTime;

use crate::api::{self, Activity, Client, Profile};
use crate::cli::{date, days_left, key_name};
use crate::error::{Error, Kind, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Live,
    Expiring,
    Expired,
    Disabled,
    Revoked,
}

#[derive(Clone, Debug)]
pub struct Ca {
    pub uuid: String,
    pub name: String,
    /// Self-signed; the parent of other CAs may be one the account does not see
    pub root: bool,
    pub parent: Option<usize>,
    /// `RSA`, `EC` or `Ed25519`; certificates follow it
    pub family: String,
    pub algorithm: String,
    pub owner: String,
    pub days: i64,
    pub validity: i64,
    pub until: String,
    pub available: bool,
    pub revoked: bool,
    pub allow_sub: bool,
    /// The account may request certificates from it
    pub bound: bool,
    /// The account may change it
    pub managed: bool,
}

#[derive(Clone, Debug)]
pub struct Cert {
    pub uuid: String,
    pub name: String,
    pub ca: Option<usize>,
    pub algorithm: String,
    pub owner: String,
    pub days: i64,
    pub validity: i64,
    pub until: String,
    pub revoked: bool,
}

#[derive(Default)]
pub struct Data {
    pub user: Option<Profile>,
    pub version: String,
    pub cas: Vec<Ca>,
    pub certs: Vec<Cert>,
    pub activity: Vec<Activity>,
}

fn phase(days: i64) -> Phase {
    match days {
        d if d < 0 => Phase::Expired,
        d if d < 30 => Phase::Expiring,
        _ => Phase::Live,
    }
}

impl Ca {
    pub fn phase(&self) -> Phase {
        match (self.revoked, self.available) {
            (true, _) => Phase::Revoked,
            (_, false) => Phase::Disabled,
            _ => phase(self.days),
        }
    }

    pub fn life(&self) -> f32 {
        life(self.days, self.validity)
    }
}

impl Cert {
    pub fn phase(&self) -> Phase {
        if self.revoked { Phase::Revoked } else { phase(self.days) }
    }

    pub fn life(&self) -> f32 {
        life(self.days, self.validity)
    }
}

/// Share of the validity that is left, 0..1
fn life(days: i64, validity: i64) -> f32 {
    (days as f32 / validity.max(1) as f32).clamp(0.0, 1.0)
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

/// Nothing instead of an error for what the account or its token may not see
fn optional<T: Default>(result: Result<T>) -> Result<T> {
    match result {
        Err(Error { kind: Kind::Denied, .. }) => Ok(T::default()),
        other => other,
    }
}

pub fn load(client: &Client) -> Result<Data> {
    // The first call alone, so a sign-in that has to be renewed is renewed once
    let user = optional(client.profile().map(Some))?;
    std::thread::scope(|s| {
        let bound = s.spawn(|| client.cas());
        let managed = s.spawn(|| optional(client.managed_cas()));
        let certs = s.spawn(|| client.certs(""));
        let activity = s.spawn(|| optional(client.activity(100)));
        let version = optional(client.version())?;
        let failed = |_| Error::failed(tr!("Loading failed", "加载失败"));
        let (cas, certs) =
            assemble(bound.join().map_err(failed)??, managed.join().map_err(failed)??, certs.join().map_err(failed)??);
        Ok(Data { user, version, cas, certs, activity: activity.join().map_err(failed)?? })
    })
}

fn assemble(bound: Vec<api::Ca>, managed: Vec<api::Ca>, certs: Vec<api::Cert>) -> (Vec<Ca>, Vec<Cert>) {
    let has = |list: &[api::Ca], uuid: &str| list.iter().any(|c| c.uuid == uuid);
    let mut all = managed.clone();
    all.extend(bound.iter().filter(|c| !has(&managed, &c.uuid)).cloned());
    all.sort_by_key(|c| c.not_before);
    let position = |uuid: &str| all.iter().position(|c| c.uuid == uuid);
    let span = |from: OffsetDateTime, to: OffsetDateTime| (to - from).whole_days();
    let cas = all
        .iter()
        .enumerate()
        .map(|(i, c)| Ca {
            uuid: c.uuid.clone(),
            name: c.comment.clone(),
            root: c.parent_ca.is_none(),
            parent: c.parent_ca.as_deref().and_then(position).filter(|&p| p != i),
            family: c.algorithm.clone(),
            algorithm: key_name(&c.algorithm, c.key_size),
            owner: c.owner.clone(),
            days: days_left(c.not_after),
            validity: span(c.not_before, c.not_after),
            until: date(c.not_after),
            available: c.available,
            revoked: c.revoked_at.is_some(),
            allow_sub: c.allow_sub_ca.unwrap_or(c.parent_ca.is_none()),
            bound: has(&bound, &c.uuid),
            managed: has(&managed, &c.uuid),
        })
        .collect();
    let certs = certs
        .iter()
        .map(|c| Cert {
            uuid: c.uuid.clone(),
            name: c.comment.clone(),
            ca: position(&c.ca_uuid),
            algorithm: key_name(&c.algorithm, c.key_size),
            owner: c.owner.clone(),
            days: days_left(c.not_after),
            validity: span(c.not_before, c.not_after),
            until: date(c.not_after),
            revoked: c.revoked_at.is_some(),
        })
        .collect();
    (cas, certs)
}

/// Fictional data for the tests
#[cfg(test)]
pub fn demo() -> Data {
    let cas = [
        ("Example Root CA", None, "RSA", 3120, true),
        ("Lab Root CA", None, "EC", 2210, true),
        ("Server Intermediate", Some(0), "RSA", 1204, true),
        ("Web Issuing CA", Some(2), "EC", 688, true),
        ("Device Issuing CA", Some(1), "Ed25519", 24, true),
        ("Legacy Issuing CA", Some(2), "RSA", 95, false),
    ];
    let certs = [
        ("www.example.com", Some(3), 6),
        ("mail.corp.example", Some(3), 27),
        ("sensor-07.lab.example", Some(4), 340),
        ("wiki.old.example", Some(5), -12),
        ("from-elsewhere.example", None, 200),
    ];
    let activity = |action: &str| Activity {
        time: OffsetDateTime::now_utc(),
        action: action.into(),
        success: true,
        by_me: Some(true),
        client: Some("CLI".into()),
        target_type: None,
        target_id: None,
        target_name: Some("www.example.com".into()),
    };
    Data {
        user: Some(Profile { username: "alice".into(), display_name: None, email: None, role: 2 }),
        version: "4.0.0".into(),
        cas: cas
            .into_iter()
            .map(|(name, parent, family, days, available)| Ca {
                uuid: format!("ca-{name}"),
                name: name.into(),
                root: parent.is_none(),
                parent,
                family: family.into(),
                algorithm: family.into(),
                owner: "alice".into(),
                days,
                validity: 3650,
                until: "2030-01-01".into(),
                available,
                revoked: false,
                allow_sub: parent.is_none_or(|p| p == 0),
                bound: parent.is_some(),
                managed: true,
            })
            .collect(),
        certs: certs
            .into_iter()
            .map(|(name, ca, days)| Cert {
                uuid: format!("cert-{name}"),
                name: name.into(),
                ca,
                algorithm: "EC P-256".into(),
                owner: "alice".into(),
                days,
                validity: 365,
                until: "2027-01-01".into(),
                revoked: false,
            })
            .collect(),
        activity: ["SSL_ISSUE", "LOGIN", "SOMETHING_NEW"].map(activity).into(),
    }
}
