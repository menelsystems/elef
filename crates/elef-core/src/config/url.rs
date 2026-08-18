//! `ELEF_DATABASE_URL` sugar: `postgres[ql]://user:pass@host:port/dbname?sslmode=...`

use super::error::ConfigError;

/// The pieces pulled out of a `postgres://` URL. Any field left `None`
/// simply wasn't present in the URL; the caller decides defaults and
/// override precedence against explicit `ELEF_SERVER_*` vars.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct DatabaseUrlParts {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub dbname: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub sslmode: Option<String>,
}

pub(super) fn parse_database_url(raw: &str) -> Result<DatabaseUrlParts, ConfigError> {
    let err = |reason: &str| ConfigError::InvalidDatabaseUrl {
        value: raw.to_string(),
        reason: reason.to_string(),
    };

    let rest = raw
        .strip_prefix("postgresql://")
        .or_else(|| raw.strip_prefix("postgres://"))
        .ok_or_else(|| err("expected scheme postgres:// or postgresql://"))?;

    // Split off the query string first (only `sslmode` is recognized).
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (rest, None),
    };

    // Split authority from path (dbname). Path is everything after the
    // first '/'.
    let (authority, path) = rest
        .split_once('/')
        .ok_or_else(|| err("missing /<dbname> path segment"))?;
    if authority.is_empty() {
        return Err(err("missing host"));
    }

    let dbname = if path.is_empty() {
        None
    } else {
        Some(percent_decode(path).map_err(|()| err("invalid percent-encoding in dbname"))?)
    };

    // Split userinfo from hostport on the last '@' (passwords may contain
    // percent-encoded '@', but not a literal one).
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };

    let (user, password) = match userinfo {
        None => (None, None),
        Some(u) => match u.split_once(':') {
            Some((user, pass)) => (
                Some(percent_decode(user).map_err(|()| err("invalid percent-encoding in user"))?),
                Some(
                    percent_decode(pass)
                        .map_err(|()| err("invalid percent-encoding in password"))?,
                ),
            ),
            None => (
                Some(percent_decode(u).map_err(|()| err("invalid percent-encoding in user"))?),
                None,
            ),
        },
    };

    if hostport.is_empty() {
        return Err(err("missing host"));
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let port = p
                .parse::<u16>()
                .map_err(|_| err("invalid port in database URL"))?;
            (h.to_string(), Some(port))
        }
        None => (hostport.to_string(), None),
    };
    if host.is_empty() {
        return Err(err("missing host"));
    }

    let sslmode = query.and_then(|q| {
        q.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == "sslmode").then(|| v.to_string())
        })
    });

    Ok(DatabaseUrlParts {
        host: Some(host),
        port,
        dbname,
        user,
        password,
        sslmode,
    })
}

fn percent_decode(s: &str) -> Result<String, ()> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or(())?;
            let byte = u8::from_str_radix(hex, 16).map_err(|_| ())?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_url_with_port_and_sslmode() {
        let p =
            parse_database_url("postgres://alice:s3cr3t@db.internal:5433/appdb?sslmode=require")
                .unwrap();
        assert_eq!(p.host.as_deref(), Some("db.internal"));
        assert_eq!(p.port, Some(5433));
        assert_eq!(p.dbname.as_deref(), Some("appdb"));
        assert_eq!(p.user.as_deref(), Some("alice"));
        assert_eq!(p.password.as_deref(), Some("s3cr3t"));
        assert_eq!(p.sslmode.as_deref(), Some("require"));
    }

    #[test]
    fn postgresql_scheme_accepted() {
        let p = parse_database_url("postgresql://alice:pw@host/db").unwrap();
        assert_eq!(p.host.as_deref(), Some("host"));
    }

    #[test]
    fn without_port_defaults_to_none() {
        let p = parse_database_url("postgres://alice:pw@host/db").unwrap();
        assert_eq!(p.port, None);
    }

    #[test]
    fn percent_encoded_password() {
        let p = parse_database_url("postgres://alice:p%40ss%2Fw0rd@host:5432/db").unwrap();
        assert_eq!(p.password.as_deref(), Some("p@ss/w0rd"));
    }

    #[test]
    fn percent_encoded_user() {
        let p = parse_database_url("postgres://us%20er:pw@host/db").unwrap();
        assert_eq!(p.user.as_deref(), Some("us er"));
    }

    #[test]
    fn no_userinfo() {
        let p = parse_database_url("postgres://host:5432/db").unwrap();
        assert_eq!(p.user, None);
        assert_eq!(p.password, None);
    }

    #[test]
    fn user_without_password() {
        let p = parse_database_url("postgres://alice@host/db").unwrap();
        assert_eq!(p.user.as_deref(), Some("alice"));
        assert_eq!(p.password, None);
    }

    #[test]
    fn rejects_bad_scheme() {
        assert!(parse_database_url("mysql://host/db").is_err());
    }

    #[test]
    fn rejects_missing_dbname_segment() {
        assert!(parse_database_url("postgres://host").is_err());
    }

    #[test]
    fn rejects_bad_port() {
        assert!(parse_database_url("postgres://host:notaport/db").is_err());
    }

    #[test]
    fn empty_dbname_is_none() {
        let p = parse_database_url("postgres://host:5432/").unwrap();
        assert_eq!(p.dbname, None);
    }
}
