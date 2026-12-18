//! Signed downloads (docs/security.md): a game or launcher archive is installed only when its
//! SHA-256 matches the release's SHA256SUMS and that list is signed by one of the keys built in
//! from crates/horizon-release-sign/release-keys.txt. A release from before signing installs only
//! with the SHA-256 pinned for it in legacy-releases.txt (a rollback). Anything else is refused
//! with a message saying why.

use horizon_release_sign::{PublicKey, SIGNATURE, SIGNATURE_V2, SUMS};

/// Where a release's attached file downloads from (GitHub's fixed address for it): `repo` is the
/// repository that publishes the release, this fork's or Horizon's own.
pub fn asset_url(repo: &str, tag: &str, name: &str) -> String {
    format!("https://github.com/{repo}/releases/download/{tag}/{name}")
}

/// The signed SHA-256 of `asset` in release `tag` of `repo`, fetching its SHA256SUMS and
/// SHA256SUMS.sig with `fetch` (None: the release has no such file), or why the download must be
/// refused. A release from before signing gets its pinned SHA-256, whatever files it carries now.
pub fn digest(
    repo: &str,
    tag: &str,
    asset: &str,
    keys: &[PublicKey],
    fetch: impl Fn(&str) -> Result<Option<Vec<u8>>, String>,
) -> Result<String, String> {
    if let Some(hex) = horizon_release_sign::legacy_digest(tag, asset) {
        return Ok(hex.to_owned());
    }
    let sums = fetch(&asset_url(repo, tag, SUMS))?;
    let signature = fetch(&asset_url(repo, tag, SIGNATURE))?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    horizon_release_sign::signed_digest(tag, asset, sums.as_deref(), signature.as_deref(), keys)
}

/// The signed SHA-256 of `asset` in the Nightly of `repo` published under `tag` (`nightly`, or a
/// dated `nightly-<date>`) that installs as `version` (`nightly-<date>-<commit>`, parsed strictly
/// from its title by `horizon_release_sign::nightly_title_version`): its SHA256SUMS.v2.sig must
/// sign the checksums for exactly that version, so an older Nightly can't be served as a newer
/// one. The channel's SHA256SUMS.sig is for launchers from before and is not read.
pub fn nightly_digest(
    repo: &str,
    tag: &str,
    version: &str,
    asset: &str,
    keys: &[PublicKey],
    fetch: impl Fn(&str) -> Result<Option<Vec<u8>>, String>,
) -> Result<String, String> {
    let sums = fetch(&asset_url(repo, tag, SUMS))?;
    let signature = fetch(&asset_url(repo, tag, SIGNATURE_V2))?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    horizon_release_sign::nightly_digest(
        version,
        asset,
        sums.as_deref(),
        signature.as_deref(),
        keys,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{REPO, UPSTREAM_REPO};
    use horizon_release_sign::{sha256_hex, sums_file, SigningKey};

    #[test]
    fn the_launcher_ships_with_a_release_key() {
        // With no key in release-keys.txt every release after the pinned ones would be refused:
        // this fails until the release environment's public key is listed (docs/security.md).
        assert!(
            !horizon_release_sign::trusted_keys().is_empty(),
            "crates/horizon-release-sign/release-keys.txt lists no key"
        );
    }

    #[test]
    fn releases_from_before_signing_install_only_with_their_pinned_files() {
        let tampered =
            |_: &str| -> Result<Option<Vec<u8>>, String> { Ok(Some(b"anything".to_vec())) };
        let pinned =
            horizon_release_sign::legacy_digest("v2026.10.12", "horizon-linux-x86_64.tar.gz")
                .expect("v2026.10.12 is from before signing");
        assert_eq!(
            digest(
                REPO,
                "v2026.10.12",
                "horizon-linux-x86_64.tar.gz",
                &[],
                tampered
            ),
            Ok(pinned.to_owned())
        );
    }

    #[test]
    fn only_archives_signed_by_a_built_in_key_install() {
        let (key, _) = SigningKey::generate().unwrap();
        let sums = sums_file(&[("horizon.zip".into(), sha256_hex(b"game"))]);
        let signature = key.sign("v2099.01.01", sums.as_bytes());
        // GitHub as it answers for a signed release (any tag: the files are what a replay would serve).
        let signed = |url: &str| -> Result<Option<Vec<u8>>, String> {
            assert!(url.starts_with(&format!("https://github.com/{REPO}/releases/download/")));
            Ok(Some(
                if url.ends_with(".sig") {
                    signature.clone()
                } else {
                    sums.clone()
                }
                .into_bytes(),
            ))
        };
        let keys = [key.public()];
        assert_eq!(
            digest(REPO, "v2099.01.01", "horizon.zip", &keys, signed),
            Ok(sha256_hex(b"game"))
        );
        // Signed for another tag, by another key, or not listing the archive: refused.
        assert!(digest(REPO, "v2099.01.02", "horizon.zip", &keys, signed).is_err());
        let (other, _) = SigningKey::generate().unwrap();
        assert!(digest(
            REPO,
            "v2099.01.01",
            "horizon.zip",
            &[other.public()],
            signed
        )
        .is_err());
        assert!(digest(REPO, "v2099.01.01", "other.zip", &keys, signed).is_err());
        // No checksums (a release from before signing): refused, saying so.
        let unsigned = |_: &str| -> Result<Option<Vec<u8>>, String> { Ok(None) };
        let refused = digest(REPO, "v2099.01.01", "horizon.zip", &keys, unsigned).unwrap_err();
        assert!(refused.contains("not signed"), "{refused}");
        // Checksums that can't be fetched are an error too, never a pass.
        let offline = |_: &str| -> Result<Option<Vec<u8>>, String> { Err("No connection".into()) };
        assert!(digest(REPO, "v2099.01.01", "horizon.zip", &keys, offline).is_err());
    }

    /// The release channel never installs what was signed for a Nightly, whatever tag it is served
    /// under; a Nightly installs only with its own version's signature (SHA256SUMS.v2.sig), never the
    /// channel's, another Nightly's or a release's.
    #[test]
    fn the_release_channel_refuses_nightly_signatures() {
        const VERSION: &str = "nightly-2026-10-28-0c02067";
        let (key, _) = SigningKey::generate().unwrap();
        let keys = [key.public()];
        let sums = sums_file(&[("horizon.zip".into(), sha256_hex(b"game"))]);
        // Serves SHA256SUMS, SHA256SUMS.sig signed for `channel` and SHA256SUMS.v2.sig for `v2`.
        let serving = |channel: &'static str, v2: &'static str| {
            let (one, two) = (
                key.sign(channel, sums.as_bytes()),
                key.sign(v2, sums.as_bytes()),
            );
            let sums = sums.clone();
            move |url: &str| -> Result<Option<Vec<u8>>, String> {
                Ok(Some(
                    if url.ends_with(SIGNATURE_V2) {
                        two.clone()
                    } else if url.ends_with(SIGNATURE) {
                        one.clone()
                    } else {
                        sums.clone()
                    }
                    .into_bytes(),
                ))
            }
        };
        let nightly = serving(horizon_release_sign::NIGHTLY, VERSION);
        assert_eq!(
            nightly_digest(REPO, "nightly", VERSION, "horizon.zip", &keys, &nightly),
            Ok(sha256_hex(b"game"))
        );
        // Another version than the one signed (an older Nightly served as tonight's, or the reverse).
        assert!(nightly_digest(
            REPO,
            "nightly",
            "nightly-2026-10-29-1111111",
            "horizon.zip",
            &keys,
            &nightly
        )
        .is_err());
        for tag in ["v0.2.81", "nightly", "nightly-2026-10-27"] {
            assert!(
                digest(REPO, tag, "horizon.zip", &keys, &nightly).is_err(),
                "{tag}"
            );
        }
        // Only the channel's signature (a Nightly from before v2): refused by a current launcher.
        let old = |url: &str| -> Result<Option<Vec<u8>>, String> {
            if url.ends_with(SIGNATURE_V2) {
                Ok(None)
            } else {
                nightly(url)
            }
        };
        let refused =
            nightly_digest(REPO, "nightly", VERSION, "horizon.zip", &keys, old).unwrap_err();
        assert!(refused.contains("SHA256SUMS.v2.sig"), "{refused}");
        let release = serving("v0.2.81", "v0.2.81");
        assert!(digest(REPO, "v0.2.81", "horizon.zip", &keys, &release).is_ok());
        assert!(nightly_digest(REPO, "nightly", VERSION, "horizon.zip", &keys, &release).is_err());
    }

    /// Horizon's own Nightly (2026-12-13, upstream commit 7ec3f5b) is signed by the public key
    /// this launcher trusts for game builds, so the launcher can install the latest Horizon
    /// Nightly directly from horizon-rust/horizon.
    #[test]
    fn upstream_horizon_nightlies_verify_with_a_trusted_key() {
        const VERSION: &str = "nightly-2026-12-13-7ec3f5b";
        const SUMS: &str = "\
d7b952a591caa323d8f02cd7b25d876fc475abf8c60ee658e7c3b4b14d3a3774  horizon-linux-x86_64.tar.gz
9d02f11c2b515c435fe0e4b9a08ad449d747d49fa6e52550408fcf1fabd77ab2  horizon-windows-x64.zip
90a3efa74a6abb13e797368ec3a0c580e62627d0e22b941195fad69001ada431  horizon-windows-arm64.zip
2a2f77d680a30b8e4cfa6afd829017b483faed323378bc9e6b61c1cd7881c8e7  horizon-linux-musl-x86_64.tar.gz
fbbfb01bf4802667c50e56e7c7dfe97160a0a93d90a4de5275df6d4bc49f3e2a  horizon-macos-arm64.zip
4b2bba763d8fbe161df043a5b5e573b16bdeda33dd825103deafa22d3a9107d6  horizon-macos-x64.zip
529a7f3dc88b7ad72b7e5011a052639781a52e8d709ec4f164b8f3f6f141937b  horizon-server-linux-x86_64.tar.gz
5c5995db2eb91ec17391b489f28585180039323169a3aed809d8d3329a3755ab  horizon-source.tar.gz
01913d2ff792c6576a09511dd779378412b83c840c60a005871d1385dd3866e6  sdk.json
";
        const SIGNATURE: &str = "5N5sM6gSALw+9jJoUbBQNQLJjOaJudXguit57Hbznez3mI0UuP4tUS8Dzi16a/4Hn4Jl4EIbppj3pkIKsvMsBw==";
        assert_eq!(
            horizon_release_sign::nightly_digest(
                VERSION,
                "horizon-linux-x86_64.tar.gz",
                Some(SUMS.as_bytes()),
                Some(SIGNATURE),
                &horizon_release_sign::trusted_keys(),
            ),
            Ok("d7b952a591caa323d8f02cd7b25d876fc475abf8c60ee658e7c3b4b14d3a3774".into())
        );
    }

    /// An upstream Nightly's checksums are fetched from Horizon's own release, not this fork's.
    #[test]
    fn checksums_are_fetched_from_the_release_own_repository() {
        let (key, _) = SigningKey::generate().unwrap();
        let sums = sums_file(&[("horizon.zip".into(), sha256_hex(b"game"))]);
        let version = "nightly-2026-12-13-7ec3f5b";
        let signature = key.sign(version, sums.as_bytes());
        let asked = std::cell::RefCell::new(Vec::new());
        let fetch = |url: &str| -> Result<Option<Vec<u8>>, String> {
            asked.borrow_mut().push(url.to_owned());
            let prefix = format!("https://github.com/{UPSTREAM_REPO}/releases/download/nightly/");
            assert!(url.starts_with(&prefix), "{url}");
            Ok(Some(
                if url.ends_with(SIGNATURE_V2) {
                    signature.clone()
                } else {
                    sums.clone()
                }
                .into_bytes(),
            ))
        };
        assert_eq!(
            nightly_digest(
                UPSTREAM_REPO,
                "nightly",
                version,
                "horizon.zip",
                &[key.public()],
                fetch,
            ),
            Ok(sha256_hex(b"game"))
        );
        assert_eq!(asked.borrow().len(), 2);
    }
}
