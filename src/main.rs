//! # Installation
//!
//! Precompiled binaries for `apkeep` on various platforms can be downloaded
//! [here](https://github.com/EFForg/apkeep/releases).
//!
//! To install from `crates.io`, simply [install rust](https://www.rust-lang.org/tools/install) and
//! run
//!
//! ```shell
//! cargo install apkeep
//! ```
//!
//! Or to install from the latest commit in our repository, run
//!
//! ```shell
//! cargo install --git https://github.com/EFForg/apkeep.git
//! ```
//!
//! If using on an Android platform, [`termux`](https://termux.org/) must be installed first.
//! Upgrade to the latest packages with `pkg update`, then install the `apkeep` precompiled binary
//! as described above or run `pkg install apkeep` to install from the `termux` repository.
//!
//! Docker images are also available through the GitHub Container Registry. Aside from using a
//! specific release version, the following floating tags are available:
//!
//! - stable: tracks the latest stable release (recommended)
//! - latest: tracks the latest release, including pre-releases
//! - edge: tracks the latest commit
//!
//! # Usage
//!
//! See [`USAGE`](https://github.com/EFForg/apkeep/blob/master/USAGE).
//!
//! # Examples
//!
//! The simplest example is to download a single APK to the current directory:
//!
//! ```shell
//! apkeep -a com.instagram.android .
//! ```
//!
//! To download directly from the default source, Google Play, you will first have to [obtain an AAS token](USAGE-google-play.md).
//! Then,
//!
//! ```shell
//! apkeep -a com.instagram.android -e 'someone@gmail.com' -t aas_token .
//! ```
//!
//! For more google play usage examples, such as specifying a device configuration, timezone or
//! locale, refer to the [`USAGE-google-play.md`](USAGE-google-play.md) document.
//!
//! To download from the F-Droid open source repository:
//!
//! ```shell
//! apkeep -a org.mozilla.fennec_fdroid -d f-droid .
//! ```
//!
//! For more F-Droid usage examples, such as downloading from F-Droid mirrors or other F-Droid
//! repositories, refer to the [`USAGE-fdroid.md`](USAGE-fdroid.md) document.
//!
//! You can also download from APKPure, but this should be used *only* for research purposes. Please see the [`USAGE-apkpure.md`](USAGE-apkpure.md) document.
//!
//! To download a specific version of an APK, use the `@version` convention. For Google Play,
//! the version is the app's numeric version code:
//!
//! ```shell
//! apkeep -a com.instagram.android@123456789 -e 'someone@gmail.com' -t aas_token .
//! ```
//!
//! For F-Droid and APKPure, it is the version name:
//!
//! ```shell
//! apkeep -a org.mozilla.fennec_fdroid@1.2.3 -d f-droid .
//! ```
//!
//! Or, to list what versions are available, use `-l`:
//!
//! ```shell
//! apkeep -l -a org.mozilla.fennec_fdroid -d f-droid
//! ```
//!
//! Refer to [`USAGE`](https://github.com/EFForg/apkeep/blob/master/USAGE) to download multiple
//! APKs in a single run.
//!
//! All the above examples can also be used in Docker with minimal changes. For example, to
//! download a single APK to your chosen output directory:
//!
//! ```shell
//! docker run --rm -v output_path:/output ghcr.io/efforg/apkeep:stable -a com.instagram.android
//! /output
//! ```
//!
//! # Specify a CSV file or individual app ID
//!
//! You can either specify a CSV file which lists the apps to download, or an individual app ID.
//! If you specify a CSV file and the app ID is not specified by the first column, you'll have to
//! use the --field option as well.  If you have a simple file with one app ID per line, you can
//! just treat it as a CSV with a single field.
//!
//! # Download Sources
//!
//! You can use this tool to download from a few distinct sources.
//!
//! * The Google Play Store (`-d google-play`), given an email address and AAS token
//! * APKPure (`-d apk-pure`), a third-party site hosting APKs available on the Play Store
//! * F-Droid (`-d f-droid`), a repository for free and open-source Android apps. `apkeep`
//! verifies that these APKs are signed by the F-Droid maintainers, and alerts the user if an APK
//! was downloaded but could not be verified
//!
//! # Usage Note
//!
//! Users should not use app lists or choose so many parallel APK fetches as to place unreasonable
//! or disproportionately large load on the infrastructure of the app distributor.
//!
//! When using with the Google Play Store as the download source, a few considerations should be
//! made:
//!
//! * Google may terminate your Google account based on Terms of Service violations.  Read their
//! [Terms of Service](https://play.google.com/about/play-terms/index.html), avoid violating it,
//! and choose an account where this outcome is acceptable.
//! * Paid and DRM apps will not be available.
//! * Using Tor will make it a lot more likely that the download will fail.

use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Write, Read};
use std::path::{Path, PathBuf};

use configparser::ini::Ini;

mod cli;
use cli::DownloadSource;

mod config;
mod consts;
mod util;

mod download_sources;
use download_sources::google_play;
use download_sources::fdroid;
use download_sources::apkpure;

type CSVList = Vec<(String, Option<String>)>;
fn fetch_csv_list(csv: &str, field: usize, version_field: Option<usize>) -> Result<CSVList, Box<dyn Error>> {
    Ok(parse_csv_text(fs::read_to_string(csv)?, field, version_field))
}

fn parse_csv_text(text: String, field: usize, version_field: Option<usize>) -> Vec<(String, Option<String>)> {
    let field = field - 1;
    let version_field = version_field.map(|version_field| version_field - 1);
    text.split('\n')
        .filter_map(|l| {
            let entry = l.trim();
            let mut entry_vec = entry.split(',').collect::<Vec<&str>>();
            if entry_vec.len() > field && !(entry_vec.len() == 1 && entry_vec[0].is_empty()) {
                match version_field {
                    Some(mut version_field) if entry_vec.len() > version_field => {
                        if version_field > field {
                            version_field -= 1;
                        }
                        let app_id = String::from(entry_vec.remove(field));
                        let app_version = String::from(entry_vec.remove(version_field));
                        if !app_version.is_empty() {
                            Some((app_id, Some(app_version)))
                        } else {
                            Some((app_id, None))
                        }
                    },
                    _ => Some((String::from(entry_vec.remove(field)), None)),
                }
            } else {
                None
            }
        })
        .collect()
}

fn load_config(ini_file: Option<PathBuf>) -> Result<Ini, Box<dyn Error>> {
    let mut conf = Ini::new();
    let config_path = match ini_file {
        Some(ini_file) => ini_file,
        None => {
            let mut config_path = config::config_dir()?;
            config_path.push("apkeep.ini");
            config_path
        }
    };
    let mut config_fp = File::open(&config_path)?;
    let mut contents = String::new();
    config_fp.read_to_string(&mut contents)?;
    conf.read(contents)?;
    Ok(conf)
}

fn non_empty_env_with(get_env: impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    get_env(name).filter(|v| !v.is_empty())
}

fn resolve_google_credentials(
    mut email: Option<String>,
    mut aas_token: Option<String>,
    mut auth_token: Option<String>,
    get_env: impl Fn(&str) -> Option<String>,
    load_ini: impl FnOnce() -> Option<Ini>,
) -> (Option<String>, Option<String>, Option<String>) {
    if email.is_none() {
        email = non_empty_env_with(&get_env, "GOOGLE_EMAIL");
    }
    if aas_token.is_none() && auth_token.is_none() {
        aas_token = non_empty_env_with(&get_env, "GOOGLE_AAS_TOKEN");
        if aas_token.is_none() {
            auth_token = non_empty_env_with(&get_env, "GOOGLE_AUTH_TOKEN");
        }
    }

    if email.is_none() || (aas_token.is_none() && auth_token.is_none()) {
        if let Some(conf) = load_ini() {
            if email.is_none() {
                email = conf.get("google", "email").filter(|v| !v.is_empty());
            }
            if aas_token.is_none() && auth_token.is_none() {
                aas_token = conf.get("google", "aas_token").filter(|v| !v.is_empty());
                if aas_token.is_none() {
                    auth_token = conf.get("google", "auth_token").filter(|v| !v.is_empty());
                }
            }
        }
    }

    (email, aas_token, auth_token)
}

fn main() {
    // Decoding Google Play protobuf responses recurses once per level of message
    // nesting, and popular apps can return deeply nested listings. On Windows the
    // main thread only gets a 1 MiB stack (and musl uses 128 KiB), which some apps
    // overflow. Run the async runtime on a dedicated thread with a larger stack;
    // cap it at 8 MiB on 32-bit targets to avoid exhausting virtual address space.
    #[cfg(target_pointer_width = "64")]
    const STACK_SIZE: usize = 64 * 1024 * 1024;
    #[cfg(not(target_pointer_width = "64"))]
    const STACK_SIZE: usize = 8 * 1024 * 1024;

    let main_thread = std::thread::Builder::new()
        .name("apkeep-main".to_string())
        .stack_size(STACK_SIZE)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(STACK_SIZE)
                .build()
                .expect("failed to build tokio runtime")
                .block_on(run());
        })
        .expect("failed to spawn main worker thread");
    main_thread.join().expect("main worker thread panicked");
}

async fn run() {
    let usage = {
        cli::app().render_usage()
    };
    let matches = cli::app().get_matches();

    let mut download_source = *matches.get_one::<DownloadSource>("download_source").unwrap();
    let options: HashMap<&str, &str> = match matches.get_one::<String>("options") {
        Some(options) => {
            let mut options_map = HashMap::new();
            for option in options.split(",") {
                match option.split_once("=") {
                    Some((key, value)) => {
                        options_map.insert(key, value);
                    },
                    None => {}
                }
            }
            options_map
        },
        None => HashMap::new()
    };

    let oauth_token = matches.get_one::<String>("google_oauth_token").map(|v| v.to_string());
    if oauth_token.is_some() {
        download_source = DownloadSource::GooglePlay;
    }
    let list: Vec<(String, Option<String>)> = if oauth_token.is_none() {
        match matches.get_one::<String>("app") {
            Some(app) => {
                let mut app_vec: Vec<String> = app.splitn(2, '@').map(String::from).collect();
                let app_id = app_vec.remove(0);
                let app_version = match app_vec.len() {
                    1 => Some(app_vec.remove(0)),
                    _ => None,
                };
                vec![(app_id, app_version)]
            },
            None => {
                let csv = matches.get_one::<String>("csv").unwrap();
                let field = *matches.get_one::<usize>("field").unwrap();
                let version_field = matches.get_one::<usize>("version_field").map(|v| *v);
                if field < 1 {
                    println!("{}\n\nApp ID field must be 1 or greater", usage);
                    std::process::exit(1);
                }
                if let Some(version_field) = version_field {
                    if version_field < 1 {
                        println!("{}\n\nVersion field must be 1 or greater", usage);
                        std::process::exit(1);
                    }
                    if field == version_field {
                        println!("{}\n\nApp ID and Version fields must be different", usage);
                        std::process::exit(1);
                    }
                }
                match fetch_csv_list(csv, field, version_field) {
                    Ok(csv_list) => csv_list,
                    Err(err) => {
                        println!("{}\n\n{:?}", usage, err);
                        std::process::exit(1);
                    }
                }
            }
        }
    } else { Vec::new() };

    if let Some(true) = matches.get_one::<bool>("list_versions") {
        match download_source {
            DownloadSource::APKPure => {
                apkpure::list_versions(list, options).await;
            }
            DownloadSource::GooglePlay => {
                google_play::list_versions(list);
            }
            DownloadSource::FDroid => {
                fdroid::list_versions(list, options).await;
            }
        }
    } else {
        let parallel = matches.get_one::<usize>("parallel").map(|v| *v).unwrap();
        let sleep_duration = matches.get_one::<u64>("sleep_duration").map(|v| *v).unwrap();
        let outpath = matches.get_one::<String>("OUTPATH").map_or_else(|| {
            if oauth_token.is_none() {
                println!("{}\n\nOUTPATH must be specified when downloading files", usage);
                std::process::exit(1);
            }
            None
        }, |outpath| {
            match fs::canonicalize(outpath) {
                Ok(outpath) if Path::new(&outpath).is_dir() => {
                    Some(outpath)
                },
                _ => {
                    println!("{}\n\nOUTPATH is not a valid directory", usage);
                    std::process::exit(1);
                }
            }
        });

        match download_source {
            DownloadSource::APKPure => {
                apkpure::download_apps(
                    list,
                    parallel,
                    sleep_duration,
                    &outpath.unwrap(),
                    options,
                ).await;
            }
            DownloadSource::GooglePlay => {
                let email = matches
                    .get_one::<String>("google_email")
                    .map(|v| v.to_string())
                    .or_else(|| non_empty_env_with(|k| std::env::var(k).ok(), "GOOGLE_EMAIL"));

                if email.is_some() && oauth_token.is_some() {
                    google_play::request_aas_token(
                        &email.unwrap(),
                        &oauth_token.unwrap(),
                        options,
                    ).await;
                } else {
                    let aas_token = matches.get_one::<String>("google_aas_token").map(|v| v.to_string());
                    let auth_token = matches.get_one::<String>("google_auth_token").map(|v| v.to_string());
                    let accept_tos = match matches.get_one::<bool>("google_accept_tos") {
                        Some(true) => true,
                        _ => false,
                    };

                    let ini_file = matches.get_one::<String>("ini").map(|ini_file| {
                        match fs::canonicalize(ini_file) {
                            Ok(ini_file) if Path::new(&ini_file).is_file() => {
                                ini_file
                            },
                            _ => {
                                println!("{}\n\nSpecified ini is not a valid file", usage);
                                std::process::exit(1);
                            },
                        }
                    });

                    let (mut email, mut aas_token, mut auth_token) = resolve_google_credentials(
                        email,
                        aas_token,
                        auth_token,
                        |k| std::env::var(k).ok(),
                        || load_config(ini_file).ok(),
                    );

                    if email.is_none() {
                        let mut prompt_email = String::new();
                        print!("Email: ");
                        io::stdout().flush().unwrap();
                        io::stdin().read_line(&mut prompt_email).unwrap();
                        email = Some(prompt_email.trim().to_string());
                    }

                    if aas_token.is_none() && auth_token.is_none() {
                        let mut prompt_token = String::new();
                        print!("AAS Token (or AUTH Token): ");
                        io::stdout().flush().unwrap();
                        io::stdin().read_line(&mut prompt_token).unwrap();
                        let token = prompt_token.trim().to_string();
                        // Heuristic: AUTH tokens typically start with "ya29."
                        if token.starts_with("ya29.") {
                            auth_token = Some(token);
                        } else {
                            aas_token = Some(token);
                        }
                    }

                    google_play::download_apps(
                        list,
                        parallel,
                        sleep_duration,
                        &email.unwrap(),
                        aas_token.as_deref(),
                        auth_token.as_deref(),
                        &outpath.unwrap(),
                        accept_tos,
                        options,
                    )
                    .await;
                }
            }
            DownloadSource::FDroid => {
                fdroid::download_apps(list,
                    parallel,
                    sleep_duration,
                    &outpath.unwrap(),
                    options,
                ).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_string())
        }
    }

    fn ini_from(email: Option<&str>, aas: Option<&str>, auth: Option<&str>) -> Ini {
        let mut conf = Ini::new();
        let mut content = String::from("[google]\n");
        if let Some(v) = email {
            content.push_str(&format!("email = {}\n", v));
        }
        if let Some(v) = aas {
            content.push_str(&format!("aas_token = {}\n", v));
        }
        if let Some(v) = auth {
            content.push_str(&format!("auth_token = {}\n", v));
        }
        conf.read(content).unwrap();
        conf
    }

    #[test]
    fn cli_args_take_precedence_over_env_and_ini() {
        let env = env_from(&[
            ("GOOGLE_EMAIL", "env@example.com"),
            ("GOOGLE_AAS_TOKEN", "env_aas"),
            ("GOOGLE_AUTH_TOKEN", "env_auth"),
        ]);
        let res = resolve_google_credentials(
            Some("cli@example.com".to_string()),
            None,
            Some("cli_auth".to_string()),
            env,
            || panic!("ini should not be loaded when CLI supplies credentials"),
        );
        assert_eq!(
            res,
            (
                Some("cli@example.com".to_string()),
                None,
                Some("cli_auth".to_string()),
            )
        );
    }

    #[test]
    fn env_vars_take_precedence_over_ini() {
        let env = env_from(&[
            ("GOOGLE_EMAIL", "env@example.com"),
            ("GOOGLE_AAS_TOKEN", "env_aas"),
        ]);
        let res = resolve_google_credentials(None, None, None, env, || {
            panic!("ini should not be loaded when env supplies credentials")
        });
        assert_eq!(
            res,
            (
                Some("env@example.com".to_string()),
                Some("env_aas".to_string()),
                None,
            )
        );

        let env_auth = env_from(&[
            ("GOOGLE_EMAIL", "env@example.com"),
            ("GOOGLE_AUTH_TOKEN", "env_auth"),
        ]);
        let res_auth = resolve_google_credentials(None, None, None, env_auth, || {
            Some(ini_from(
                Some("ini@example.com"),
                Some("ini_aas"),
                Some("ini_auth"),
            ))
        });
        assert_eq!(
            res_auth,
            (
                Some("env@example.com".to_string()),
                None,
                Some("env_auth".to_string()),
            )
        );
    }

    #[test]
    fn empty_env_vars_fall_back_to_ini() {
        let env = env_from(&[
            ("GOOGLE_EMAIL", ""),
            ("GOOGLE_AAS_TOKEN", ""),
            ("GOOGLE_AUTH_TOKEN", ""),
        ]);
        let res = resolve_google_credentials(None, None, None, env, || {
            Some(ini_from(Some("ini@example.com"), Some("ini_aas"), None))
        });
        assert_eq!(
            res,
            (
                Some("ini@example.com".to_string()),
                Some("ini_aas".to_string()),
                None,
            )
        );
    }

    #[test]
    fn aas_token_env_wins_over_auth_token_env() {
        let env = env_from(&[
            ("GOOGLE_EMAIL", "env@example.com"),
            ("GOOGLE_AAS_TOKEN", "env_aas"),
            ("GOOGLE_AUTH_TOKEN", "env_auth"),
        ]);
        let res = resolve_google_credentials(None, None, None, env, || None);
        assert_eq!(
            res,
            (
                Some("env@example.com".to_string()),
                Some("env_aas".to_string()),
                None,
            )
        );
    }

    #[test]
    fn partial_env_vars_combine_with_ini() {
        let env = env_from(&[("GOOGLE_EMAIL", "env@example.com")]);
        let res = resolve_google_credentials(None, None, None, env, || {
            Some(ini_from(Some("ini@example.com"), None, Some("ini_auth")))
        });
        assert_eq!(
            res,
            (
                Some("env@example.com".to_string()),
                None,
                Some("ini_auth".to_string()),
            )
        );
    }
}
