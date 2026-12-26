//! `@geoLookup`: an address looked up in the MaxMind DB `SecGeoLookupDb`
//! names, its record's place fields put in `GEO`, as ModSecurity v3 puts
//! them (`src/utils/geo_lookup.cc`, the libmaxminddb branch). The engine
//! runs it, since it stores into the transaction (`Transaction::evaluate_rule`).

use std::net::IpAddr;

use wafi_common::mmdb::Reader;

/// The `GEO` keys of `value`, an IP address, in `db`: `None` when it is no
/// address or the database has no record of it (no match, as v3). The keys
/// are those v3 sets from a MaxMind database: COUNTRY_CODE, COUNTRY_NAME,
/// COUNTRY_CONTINENT, CITY, POSTAL_CODE, LATITUDE and LONGITUDE (the last
/// two as C's `%f` writes them), each when the record has it.
pub(crate) fn geo_lookup(db: &Reader, value: &str) -> Option<Vec<(&'static str, String)>> {
    let ip: IpAddr = value.parse().ok()?;
    let record = db.record_of(ip).ok()??;
    let text = |path: &[&str]| db.get::<String>(record, path).ok().flatten();
    let number = |path: &[&str]| db.get::<f64>(record, path).ok().flatten();
    let mut fields = Vec::new();
    for (key, path) in [
        ("COUNTRY_CODE", &["country", "iso_code"][..]),
        ("COUNTRY_NAME", &["country", "names", "en"]),
        ("COUNTRY_CONTINENT", &["continent", "names", "en"]),
        ("CITY", &["city", "names", "en"]),
        ("POSTAL_CODE", &["postal", "code"]),
    ] {
        if let Some(value) = text(path) {
            fields.push((key, value));
        }
    }
    for (key, path) in [
        ("LATITUDE", &["location", "latitude"][..]),
        ("LONGITUDE", &["location", "longitude"]),
    ] {
        if let Some(value) = number(path) {
            fields.push((key, format!("{value:.6}")));
        }
    }
    Some(fields)
}
