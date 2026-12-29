//! Tier-2 Untrusted Input Tests (Gap #10): `kuku-proto::url` (`RemoteAppLaunchUri`,
//! `is_safe_package_name`, `normalize_orientation`, `percent_encode`/`percent_decode`).

use kuku_proto::{
    RemoteAppLaunchUri, is_safe_package_name, normalize_orientation, percent_decode, percent_encode,
};

#[test]
fn launch_uri_scheme_and_universal_link_roundtrip_with_utf8_title() {
    let orig = RemoteAppLaunchUri {
        host: "192.168.1.20:17582".into(),
        target: "vm-android-1".into(),
        package_name: "com.miHoYo.hkrpg".into(),
        orientation: Some("landscape".into()),
        standalone: true,
        title: Some("崩坏：星穹铁道 (144Hz)".into()),
        addr: Some("10.0.0.5:17582".into()),
    };

    let scheme_url = orig.to_scheme_url();
    assert!(scheme_url.starts_with("kukuremote://launch?"));
    assert_eq!(RemoteAppLaunchUri::parse(&scheme_url), Some(orig.clone()));

    let univ_url = orig.to_universal_link();
    assert!(univ_url.starts_with("https://remote.kukuvm.com/launch?"));
    assert_eq!(RemoteAppLaunchUri::parse(&univ_url), Some(orig));

    // Legacy `vm=` alias and `standalone=false` / `standalone=0`
    let parsed_alias = RemoteAppLaunchUri::parse(
        "http://remote.kukuvm.com/launch/?host=h1&vm=vm2&pkg=com.example.app&standalone=false&orientation=P",
    )
    .expect("valid alias URL");
    assert_eq!(parsed_alias.target, "vm2");
    assert!(!parsed_alias.standalone);
    assert_eq!(parsed_alias.orientation.as_deref(), Some("portrait"));
}

#[test]
fn launch_uri_rejects_untrusted_schemes_routes_and_malicious_package_names() {
    // Wrong scheme / domain / route
    assert!(RemoteAppLaunchUri::parse("https://evil.com/launch?host=h&target=t&pkg=com.a.b").is_none());
    assert!(RemoteAppLaunchUri::parse("kukuremote://exec?host=h&target=t&pkg=com.a.b").is_none());
    assert!(RemoteAppLaunchUri::parse("kukuremote://launch").is_none());

    // Missing required parameters
    assert!(RemoteAppLaunchUri::parse("kukuremote://launch?target=t&pkg=com.a.b").is_none());
    assert!(RemoteAppLaunchUri::parse("kukuremote://launch?host=h&pkg=com.a.b").is_none());
    assert!(RemoteAppLaunchUri::parse("kukuremote://launch?host=h&target=t").is_none());

    // Malicious package names (path traversal, command injection, spaces, leading/trailing dot, >180 chars)
    let bad_pkgs = [
        "",
        "nodot",
        ".com.leading",
        "com.trailing.",
        "com.evil/../etc/passwd",
        "com.evil;rm -rf /",
        "com.evil$(id)",
        "com.evil app",
        "com.evil/sub",
    ];
    for bad in bad_pkgs {
        assert!(!is_safe_package_name(bad), "unsafe pkg must be rejected: {bad}");
        let url = format!(
            "kukuremote://launch?host=h&target=t&pkg={}",
            percent_encode(bad)
        );
        assert!(
            RemoteAppLaunchUri::parse(&url).is_none(),
            "launch URL with unsafe pkg '{bad}' must be rejected"
        );
    }

    // Overlong package name (> 180 chars) rejected; 180 chars allowed
    let ok_180 = format!("com.{}", "a".repeat(176));
    assert_eq!(ok_180.len(), 180);
    assert!(is_safe_package_name(&ok_180));
    let too_long = format!("com.{}", "a".repeat(177));
    assert!(!is_safe_package_name(&too_long));
}

#[test]
fn orientation_normalization_and_malformed_percent_decoding_are_safe() {
    assert_eq!(normalize_orientation("portrait").as_deref(), Some("portrait"));
    assert_eq!(normalize_orientation(" VERTICAL ").as_deref(), Some("portrait"));
    assert_eq!(normalize_orientation("l").as_deref(), Some("landscape"));
    assert_eq!(normalize_orientation("horizontal").as_deref(), Some("landscape"));
    assert_eq!(normalize_orientation("diagonal"), None);

    // Malformed / truncated percent sequences never panic and pass through safely
    assert_eq!(percent_decode("hello+world%21"), "hello world!");
    assert_eq!(percent_decode("trailing%"), "trailing%");
    assert_eq!(percent_decode("half%2"), "half%2");
    assert_eq!(percent_decode("bad%ZZhex"), "bad%ZZhex");
    assert_eq!(percent_decode(&percent_encode("中文/a?b=c&d=1")), "中文/a?b=c&d=1");
}
