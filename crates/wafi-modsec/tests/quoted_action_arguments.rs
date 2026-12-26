//! Action arguments in single quotes, as ModSecurity v3.0.19 reads them:
//! the quotes are not part of the value where v3's scanner allows them
//! (CRS 3 wrote `maturity:'9'` and `accuracy:'9'`); `status` and `skip`
//! take bare digits only, in v3 as here.

use wafi_modsec::ModSecurity;

#[test]
fn quoted_numeric_arguments_load() {
    let mut refused = Vec::new();
    for actions in [
        "id:1,phase:'2',pass",
        "id:1,phase:2,pass,maturity:'9'",
        "id:1,phase:2,pass,accuracy:'9'",
        "id:1,phase:2,pass,severity:'2'",
        "id:1,phase:2,pass,severity:'WARNING'",
        "id:1,phase:2,pass,rev:'2'",
        "id:1,phase:2,pass,ver:'OWASP_CRS/3.0.0'",
        "id:1,phase:'request',pass",
    ] {
        let rule = format!("SecRule ARGS \"@rx a\" \"{actions}\"");
        if let Err(e) = ModSecurity::from_string(&rule) {
            refused.push(format!("{actions}: {e}"));
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}

#[test]
fn status_and_skip_take_bare_digits_only() {
    for actions in [
        "id:1,phase:2,deny,status:'403'",
        "id:1,phase:2,pass,skip:'1'",
    ] {
        let rule = format!("SecRule ARGS \"@rx a\" \"{actions}\"");
        assert!(ModSecurity::from_string(&rule).is_err(), "{actions}");
    }
}
