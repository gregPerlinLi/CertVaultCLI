//! What the interface shows, loaded from the server in one go.

use time::OffsetDateTime;

use crate::api::{self, Activity, CaCertificate, Client, Profile};
use crate::cli::{date, days_left, key_name};
use crate::error::{Error, Kind, Result};
use crate::sky::Body;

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

/// A CA of another admin, known only because it is cross-signed with one of the account
#[derive(Clone, Debug)]
pub struct Foreign {
    pub uuid: String,
    pub name: String,
    /// It signed one of the account's CAs, else it was signed by one
    pub signs: bool,
}

/// A cross-signing in use: `from` vouches for `to`
#[derive(Clone, Debug)]
pub struct Cross {
    pub from: Body,
    pub to: Body,
    pub until: String,
}

#[derive(Default)]
pub struct Data {
    pub user: Option<Profile>,
    pub version: String,
    pub cas: Vec<Ca>,
    pub certs: Vec<Cert>,
    pub foreign: Vec<Foreign>,
    pub cross: Vec<Cross>,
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
        let managed = managed.join().map_err(failed)??;
        // Some at a time: every CA has a list of its own
        let mut signed = Vec::new();
        for some in managed.chunks(8) {
            let lists: Vec<_> = some
                .iter()
                .map(|c| c.uuid.clone())
                .map(|uuid| s.spawn(move || client.ca_certificates(&uuid)))
                .collect();
            for list in lists {
                match list.join().map_err(failed)? {
                    Ok(list) => signed.extend(list),
                    // Not permitted, or deleted in the meantime
                    Err(Error { kind: Kind::Denied | Kind::NotFound, .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let (cas, certs) = assemble(bound.join().map_err(failed)??, managed, certs.join().map_err(failed)??);
        let (foreign, cross) = cross_signings(&cas, signed);
        Ok(Data { user, version, cas, certs, foreign, cross, activity: activity.join().map_err(failed)?? })
    })
}

/// Those in use, each once, even when both CAs belong to the account or an earlier one is still valid
fn cross_signings(cas: &[Ca], mut signed: Vec<CaCertificate>) -> (Vec<Foreign>, Vec<Cross>) {
    let (mut foreign, mut cross): (Vec<Foreign>, Vec<Cross>) = (Vec::new(), Vec::new());
    signed.sort_by_key(|c| std::cmp::Reverse(c.not_after));
    for c in signed {
        let used = c.kind == "CROSS" && c.published && c.revoked_at.is_none();
        if !used || c.not_after < OffsetDateTime::now_utc() {
            continue;
        }
        let Some(issuer) = c.issuer_uuid else { continue };
        let mut body = |uuid: String, name: Option<String>, signs: bool| {
            if let Some(i) = cas.iter().position(|c| c.uuid == uuid) {
                return Body::Ca(i);
            }
            let i = foreign.iter().position(|f| f.uuid == uuid).unwrap_or_else(|| {
                foreign.push(Foreign { name: name.unwrap_or_else(|| uuid.clone()), uuid, signs });
                foreign.len() - 1
            });
            Body::Foreign(i)
        };
        let (from, to) = (body(issuer, c.issuer_name, true), body(c.ca_uuid, c.ca_name, false));
        if !cross.iter().any(|x| x.from == from && x.to == to) {
            cross.push(Cross { from, to, until: date(c.not_after) });
        }
    }
    (foreign, cross)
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
        foreign: vec![
            Foreign { uuid: "f-1".into(), name: "Partner Root CA".into(), signs: true },
            Foreign { uuid: "f-2".into(), name: "Partner Issuing CA".into(), signs: false },
        ],
        cross: [(Body::Ca(0), Body::Ca(1)), (Body::Foreign(0), Body::Ca(2)), (Body::Ca(1), Body::Foreign(1))]
            .map(|(from, to)| Cross { from, to, until: "2028-01-01".into() })
            .into(),
        activity: ["SSL_ISSUE", "LOGIN", "SOMETHING_NEW"].map(activity).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_signings_in_use_are_shown_once() {
        let cas = demo().cas;
        let now = OffsetDateTime::now_utc();
        let certificate = |from: &str, to: &str, days: i64| CaCertificate {
            ca_uuid: to.into(),
            ca_name: Some(format!("name of {to}")),
            issuer_uuid: Some(from.into()),
            issuer_name: None,
            kind: "CROSS".into(),
            not_after: now + time::Duration::days(days),
            published: true,
            revoked_at: None,
        };
        let (a, b) = (cas[0].uuid.as_str(), cas[1].uuid.as_str());
        let good = certificate(a, b, 100);
        let list = vec![
            good.clone(),
            certificate(a, b, 50),
            certificate(b, "other", 9),
            certificate(b, a, -1),
            CaCertificate { published: false, ..certificate("hidden", a, 9) },
            CaCertificate { revoked_at: Some(now), ..certificate("revoked", a, 9) },
            CaCertificate { kind: "PARENT".into(), ..certificate(b, a, 9) },
        ];
        let (foreign, cross) = cross_signings(&cas, list);
        assert_eq!(foreign.len(), 1);
        assert!(foreign[0].name == "name of other" && !foreign[0].signs);
        let pairs: Vec<_> = cross.iter().map(|c| (c.from, c.to)).collect();
        assert_eq!(pairs, [(Body::Ca(0), Body::Ca(1)), (Body::Ca(1), Body::Foreign(0))]);
        assert_eq!(cross[0].until, date(good.not_after), "the newer one");
    }
}
