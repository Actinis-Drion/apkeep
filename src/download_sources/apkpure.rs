use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use futures_util::StreamExt;
use indicatif::MultiProgress;
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_RANGE, RANGE};
use reqwest::{Url, Response};
use serde_json::json;
use tokio_dl_stream_to_disk::{AsyncDownload, error::ErrorKind as TDSTDErrorKind};
use tokio::time::{sleep, Duration as TokioDuration};

use crate::util::{OutputFormat, progress_bar::progress_wrapper};

fn http_headers(options: &HashMap<&str, &str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-cv", HeaderValue::from_static("3172501"));
    headers.insert("x-sv", sdk_header(options));
    let arch = match options.get("arch"){
        Some(arch) => {
            arch.split(";").map(|a| a.trim()).collect::<Vec<_>>().join(", ")
        },
        None => "arm64-v8a,armeabi-v7a,armeabi,x86,x86_64".to_string()
    };
    match HeaderValue::from_str(&arch) {
        Ok(abis_header) => {
            headers.insert(
                "x-abis",
                abis_header
            );
        },
        Err(_) => {
            println!("Invalid options specified, excluding device arch specification.");
        }
    }
    headers.insert("x-gp", HeaderValue::from_static("1"));
    headers
}

/// The `x-sv` header: the device SDK level APKPure filters its variants by.
/// `sdk=<level>` overrides the historical default of 29, so a caller can ask
/// for the builds a current device would get.
fn sdk_header(options: &HashMap<&str, &str>) -> HeaderValue {
    match options.get("sdk") {
        Some(sdk) if !sdk.is_empty() && sdk.len() <= 3 && sdk.bytes().all(|b| b.is_ascii_digit()) => {
            HeaderValue::from_str(sdk).unwrap()
        },
        Some(_) => {
            println!("Invalid sdk option specified, using the default SDK level 29.");
            HeaderValue::from_static("29")
        },
        None => HeaderValue::from_static("29"),
    }
}

/// True when `all_variants=true` asks for every descriptor of an exact
/// version instead of only the first one APKPure lists.
fn all_variants(options: &HashMap<&str, &str>) -> bool {
    matches!(options.get("all_variants"), Some(val) if *val == "1" || val.to_lowercase() == "true")
}

/// The parts of `body` that belong to the records of exactly `version`, in
/// the order APKPure lists them. Each runs from the end of a record's version
/// marker to the start of the next record's, so it holds every descriptor of
/// that record and none of another version's.
fn version_records<'a>(marker: &Regex, body: &'a str, version: &str) -> Vec<&'a str> {
    let markers: Vec<_> = marker.find_iter(body).collect();
    markers
        .iter()
        .enumerate()
        .filter(|(_, m)| names_version(&body[..m.start()], version))
        .map(|(i, m)| {
            let end = markers.get(i + 1).map_or(body.len(), |next| next.start());
            &body[m.end()..end]
        })
        .collect()
}

/// True when `prefix`, the text before a version marker, ends with the whole
/// version string `version`. APKPure frames the string with its one-byte
/// length, so `2.3` does not match a `1.2.3` record; a version too long for a
/// one-byte length cannot be checked that way and only has to match.
fn names_version(prefix: &str, version: &str) -> bool {
    let Some(rest) = prefix.strip_suffix(version) else {
        return false;
    };
    match u8::try_from(version.len()) {
        Ok(0) => false,
        Ok(len @ 1..=127) => rest.ends_with(char::from(len)),
        _ => true,
    }
}

/// The (kind, URL) of each download descriptor `re` finds in `regions`, in
/// the order APKPure lists them, without repeats; only the first unless `all`.
fn download_descriptors<'a>(re: &Regex, regions: impl IntoIterator<Item = &'a str>, all: bool) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    let mut descriptors = Vec::new();
    for region in regions {
        for caps in re.captures_iter(region) {
            let (Some(kind), Some(url)) = (caps.get(1), caps.get(2)) else {
                continue;
            };
            if seen.insert(url.as_str().to_string()) {
                descriptors.push((kind.as_str().to_string(), url.as_str().to_string()));
                if !all {
                    return descriptors;
                }
            }
        }
    }
    descriptors
}

/// The descriptors to download from a versions response `body`: for an exact
/// `version`, those in its records (every one if `all`, else the first); for
/// the latest version, the first one listed.
fn select_descriptors(download: &Regex, marker: &Regex, body: &str, version: Option<&str>, all: bool) -> Vec<(String, String)> {
    match version {
        Some(version) => download_descriptors(download, version_records(marker, body, version), all),
        None => download_descriptors(download, [body], false),
    }
}

/// The file name for descriptor `index` of `count`: numbered only when there
/// are several, so a single download keeps its historical name.
fn descriptor_file_name(app_string: &str, kind: &str, index: usize, count: usize) -> String {
    let extension = match kind {
        "XAPKJ" => "xapk",
        _ => "apk",
    };
    if count > 1 {
        format!("{}.variant{}.{}", app_string, index + 1, extension)
    } else {
        format!("{}.{}", app_string, extension)
    }
}

pub async fn download_apps(
    apps: Vec<(String, Option<String>)>,
    parallel: usize,
    sleep_duration: u64,
    outpath: &Path,
    options: HashMap<&str, &str>,
) {
    match options.get("acknowledge_dangers") {
        Some(val) if *val == "1" || val.to_lowercase() == "true" => {},
        _ => {
            eprintln!("The dangers of using this download source must be explicitly acknowledged: https://github.com/EFForg/apkeep/blob/master/USAGE-apkpure.md");
            std::process::exit(1);
        }
    }

    let mp = Rc::new(MultiProgress::new());
    let http_client = Rc::new(reqwest::Client::new());
    let app_arch = options.get("arch").cloned();
    let all_variants = all_variants(&options);
    let headers = http_headers(&options);
    let re = Rc::new(Regex::new(crate::consts::APKPURE_DOWNLOAD_URL_REGEX).unwrap());
    let marker = Rc::new(Regex::new(crate::consts::APKPURE_VERSION_MARKER_REGEX).unwrap());
    let version_re = Rc::new(Regex::new(crate::consts::APKPURE_VERSION_REGEX).unwrap());

    futures_util::stream::iter(
        apps.into_iter().map(|app| {
            let (app_id, app_version) = app;
            let http_client = Rc::clone(&http_client);
            let re = Rc::clone(&re);
            let marker = Rc::clone(&marker);
            let version_re = Rc::clone(&version_re);
            let headers = headers.clone();
            let mp = Rc::clone(&mp);
            let mp_log = Rc::clone(&mp);
            async move {
                let app_string = match (&app_version, app_arch) {
                    (None, None) => {
                        mp_log.suspend(|| println!("Downloading {} from APKPure...", app_id));
                        app_id.to_string()
                    },
                    (None, Some(ref arch)) => {
                        mp_log.suspend(|| println!("Downloading {} arch {} from APKPure...", app_id, arch));
                        format!("{}@{}", app_id, arch)
                    },
                    (Some(ref version), None) => {
                        mp_log.suspend(|| println!("Downloading {} version {} from APKPure...", app_id, version));
                        format!("{}@{}", app_id, version)
                    },
                    (Some(ref version), Some(ref arch)) => {
                        mp_log.suspend(|| println!("Downloading {} version {} arch {} from APKPure...", app_id, version, arch));
                        format!("{}@{}@{}", app_id, version, arch)
                    },
                };
                if sleep_duration > 0 {
                    sleep(TokioDuration::from_millis(sleep_duration)).await;
                }
                let versions_url = Url::parse(&format!("{}{}", crate::consts::APKPURE_VERSIONS_URL_FORMAT, app_id)).unwrap();
                let versions_response = http_client
                    .get(versions_url)
                    .headers(headers)
                    .send().await.unwrap();
                download_from_response(
                    versions_response,
                    &http_client,
                    &re,
                    &marker,
                    &version_re,
                    app_version.as_deref(),
                    app_arch,
                    all_variants,
                    app_string,
                    outpath,
                    mp,
                ).await;
            }
        })
    ).buffer_unordered(parallel).collect::<Vec<()>>().await;
}

#[allow(clippy::too_many_arguments)]
async fn download_from_response(
    response: Response,
    http_client: &reqwest::Client,
    re: &Regex,
    marker: &Regex,
    version_re: &Regex,
    app_version: Option<&str>,
    app_arch: Option<&str>,
    all_variants: bool,
    app_string: String,
    outpath: &Path,
    mp: Rc<MultiProgress>,
) {
    let mp_log = Rc::clone(&mp);
    match response.status() {
        reqwest::StatusCode::OK => {
            let body = response.text().await.unwrap();
            let descriptors = match app_arch {
                Some(arch) => match select_variants(http_client, re, marker, version_re, &body, arch, app_version, all_variants).await {
                    VariantSelection::Found(descriptors, fallback_version) => {
                        if let Some(version) = fallback_version {
                            mp_log.suspend(|| println!("The latest version of {} does not contain the specified arch, downloading version {}...", app_string, version));
                        }
                        descriptors
                    },
                    VariantSelection::NotAvailable => {
                        mp_log.println(format!("Could not find a download containing the specified arch for {}. Skipping...", app_string)).unwrap();
                        return;
                    },
                    VariantSelection::Unknown => select_descriptors(re, marker, &body, app_version, all_variants),
                },
                None => select_descriptors(re, marker, &body, app_version, all_variants),
            };
            if descriptors.is_empty() {
                mp_log.println(format!("Could not get download URL for {}. Skipping...", app_string)).unwrap();
                return;
            }
            let count = descriptors.len();
            for (index, (kind, download_url)) in descriptors.iter().enumerate() {
                let fname = descriptor_file_name(&app_string, kind, index, count);
                download_file(download_url, &fname, &app_string, outpath, Rc::clone(&mp)).await;
            }
        },
        _ => {
            mp_log.println(format!("Invalid app response for {}. Skipping...", app_string)).unwrap();
        }
    }
}

/// Groups download descriptors by version in the order APKPure lists them (latest first).
/// When `wanted_version` is `Some`, uses `version_records` so exact length-prefixed matching
/// and multi-descriptor extraction are preserved.
fn version_groups<'a>(
    download: &Regex,
    marker: &Regex,
    version_re: &Regex,
    body: &'a str,
    wanted_version: Option<&'a str>,
) -> Vec<(&'a str, Vec<(String, String)>)> {
    if let Some(version) = wanted_version {
        let descriptors = download_descriptors(download, version_records(marker, body, version), true);
        if descriptors.is_empty() {
            return Vec::new();
        }
        return vec![(version, descriptors)];
    }

    let markers: Vec<_> = marker.find_iter(body).collect();
    let mut groups: Vec<(&'a str, Vec<(String, String)>)> = Vec::new();
    for (i, m) in markers.iter().enumerate() {
        let prev_end = if i == 0 { 0 } else { markers[i - 1].end() };
        let Some(version) = version_re
            .captures(&body[prev_end..m.end()])
            .and_then(|caps| caps.get(1))
            .map(|v| v.as_str())
        else {
            continue;
        };
        let next_start = markers.get(i + 1).map_or(body.len(), |next| next.start());
        let descriptors = download_descriptors(download, [&body[m.end()..next_start]], true);
        if descriptors.is_empty() {
            continue;
        }
        match groups.iter_mut().find(|(v, _)| *v == version) {
            Some((_, variants)) => {
                for descriptor in descriptors {
                    if !variants.iter().any(|(_, url)| url == &descriptor.1) {
                        variants.push(descriptor);
                    }
                }
            },
            None => groups.push((version, descriptors)),
        }
    }
    groups
}

#[derive(Debug, PartialEq, Eq)]
enum VariantSelection {
    // Selected (kind, url) descriptors, and the version if it is not the latest one.
    Found(Vec<(String, String)>, Option<String>),
    NotAvailable,
    Unknown,
}

/// Choose which variant(s) to download for the requested architectures, in preference order.
/// APKPure treats `x-abis` as "what can this device run" (e.g. returning `armeabi-v7a` builds
/// when `arm64-v8a` is requested) without labelling each variant's ABI, so we inspect the
/// remote ZIP central directories directly.
#[allow(clippy::too_many_arguments)]
async fn select_variants(
    http_client: &reqwest::Client,
    download: &Regex,
    marker: &Regex,
    version_re: &Regex,
    body: &str,
    arch: &str,
    app_version: Option<&str>,
    all: bool,
) -> VariantSelection {
    let groups = version_groups(download, marker, version_re, body, app_version);
    if groups.is_empty() {
        return VariantSelection::Unknown;
    }
    let requested_abis: Vec<&str> = arch
        .split(';')
        .map(|abi| abi.trim())
        .filter(|abi| !abi.is_empty())
        .collect();
    if requested_abis.is_empty() {
        return VariantSelection::Unknown;
    }

    for (version, variants) in &groups {
        let mut variants_abis = Vec::with_capacity(variants.len());
        for (_, download_url) in variants {
            variants_abis.push(remote_abis(http_client, download_url).await);
        }

        if all && app_version.is_some() {
            let matched: Vec<(String, String)> = variants
                .iter()
                .zip(&variants_abis)
                .filter_map(|(variant, abis)| match abis {
                    // A variant without native code runs on any architecture.
                    Some(abis) if abis.is_empty() || requested_abis.iter().any(|abi| abis.contains(*abi)) => {
                        Some(variant.clone())
                    },
                    _ => None,
                })
                .collect();
            if !matched.is_empty() {
                return VariantSelection::Found(matched, None);
            }
        } else {
            for abi in &requested_abis {
                for (variant, abis) in variants.iter().zip(&variants_abis) {
                    if let Some(abis) = abis {
                        if abis.is_empty() || abis.contains(*abi) {
                            let fallback_version = if *version == groups[0].0 {
                                None
                            } else {
                                Some((*version).to_string())
                            };
                            return VariantSelection::Found(vec![variant.clone()], fallback_version);
                        }
                    }
                }
            }
        }

        if variants_abis.iter().any(|abis| abis.is_none()) {
            return VariantSelection::Unknown;
        }
    }
    VariantSelection::NotAvailable
}

struct RemoteZipEntry {
    name: String,
    stored: bool,
    compressed_size: u64,
    header_offset: u64,
}

async fn fetch_range(http_client: &reqwest::Client, url: &str, range: String) -> Option<(Vec<u8>, u64)> {
    let response = http_client.get(url).header(RANGE, format!("bytes={}", range)).send().await.ok()?;
    if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        return None;
    }
    let total = response.headers().get(CONTENT_RANGE)?.to_str().ok()?.rsplit('/').next()?.parse::<u64>().ok()?;
    Some((response.bytes().await.ok()?.to_vec(), total))
}

/// Lists the entries of a ZIP file by fetching only its central directory. The ZIP file may
/// itself be stored within the remote file at `offset` with length `size`.
async fn remote_zip_entries(http_client: &reqwest::Client, url: &str, offset: u64, size: Option<u64>) -> Option<Vec<RemoteZipEntry>> {
    const TAIL_SIZE: u64 = 65536 + 22;
    let (tail, size) = match size {
        Some(0) => return None,
        Some(size) => {
            let tail_size = TAIL_SIZE.min(size);
            let start = offset.checked_add(size.checked_sub(tail_size)?)?;
            let end = offset.checked_add(size.checked_sub(1)?)?;
            let (tail, _) = fetch_range(http_client, url, format!("{}-{}", start, end)).await?;
            (tail, size)
        },
        None => {
            let (tail, total) = fetch_range(http_client, url, format!("-{}", TAIL_SIZE)).await?;
            if total == 0 {
                return None;
            }
            (tail, total)
        },
    };
    let eocd_pos = tail.windows(4).rposition(|window| window == b"PK\x05\x06")?;
    let eocd = tail.get(eocd_pos..eocd_pos.checked_add(22)?)?;
    let directory_size = u32::from_le_bytes(eocd[12..16].try_into().ok()?) as u64;
    let directory_offset = u32::from_le_bytes(eocd[16..20].try_into().ok()?) as u64;
    if directory_size == u32::MAX as u64
        || directory_offset == u32::MAX as u64
        || directory_offset.checked_add(directory_size)? > size
    {
        return None;
    }
    let directory = if directory_size == 0 {
        Vec::new()
    } else {
        let tail_offset = size.checked_sub(tail.len() as u64)?;
        if directory_offset >= tail_offset {
            let start = usize::try_from(directory_offset.checked_sub(tail_offset)?).ok()?;
            let dir_len = usize::try_from(directory_size).ok()?;
            let end = start.checked_add(dir_len)?;
            tail.get(start..end)?.to_vec()
        } else {
            let start = offset.checked_add(directory_offset)?;
            let end = start.checked_add(directory_size.checked_sub(1)?)?;
            fetch_range(http_client, url, format!("{}-{}", start, end)).await?.0
        }
    };

    let mut entries = Vec::new();
    let mut pos: usize = 0;
    while let Some(header_end) = pos.checked_add(46) {
        let Some(header) = directory.get(pos..header_end) else {
            break;
        };
        if &header[0..4] != b"PK\x01\x02" {
            break;
        }
        let field_u16 = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]) as usize;
        let field_u32 = |at: usize| u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]]) as u64;
        let name_len = field_u16(28);
        let name_end = header_end.checked_add(name_len)?;
        entries.push(RemoteZipEntry {
            name: String::from_utf8_lossy(directory.get(header_end..name_end)?).to_string(),
            stored: field_u16(10) == 0,
            compressed_size: field_u32(20),
            header_offset: field_u32(42),
        });
        pos = name_end.checked_add(field_u16(30))?.checked_add(field_u16(32))?;
    }
    Some(entries)
}

fn lib_abis(entries: &[RemoteZipEntry], abis: &mut HashSet<String>) {
    for entry in entries {
        if let Some(abi) = entry.name.strip_prefix("lib/").and_then(|path| path.split_once('/')).map(|(abi, _)| abi) {
            abis.insert(abi.to_string());
        }
    }
}

/// Determines the architectures an APK or XAPK contains native code for without downloading it.
/// Returns an empty set if it does not contain any native code, or `None` if this cannot be
/// determined.
async fn remote_abis(http_client: &reqwest::Client, url: &str) -> Option<HashSet<String>> {
    let entries = remote_zip_entries(http_client, url, 0, None).await?;
    let mut abis = HashSet::new();
    lib_abis(&entries, &mut abis);

    // An XAPK contains the native code either in split APKs named after the architecture, or
    // within the base APK.
    let apks: Vec<&RemoteZipEntry> = entries.iter().filter(|entry| entry.name.ends_with(".apk") && !entry.name.contains('/')).collect();
    for apk in &apks {
        if let Some(abi) = apk
            .name
            .strip_suffix(".apk")
            .and_then(|name| name.strip_prefix("config.").or_else(|| name.strip_prefix("split_config.")))
        {
            if let Some(abi) = crate::consts::APKPURE_SPLIT_ABIS.iter().find(|split_abi| split_abi.0 == abi) {
                abis.insert(abi.1.to_string());
            }
        }
    }
    if abis.is_empty() {
        for apk in apks.iter().filter(|apk| !apk.name.starts_with("config.") && !apk.name.starts_with("split_config.")) {
            if !apk.stored {
                return None;
            }
            let header_end = apk.header_offset.checked_add(29)?;
            let (header, _) = fetch_range(http_client, url, format!("{}-{}", apk.header_offset, header_end)).await?;
            if header.len() != 30 || &header[0..4] != b"PK\x03\x04" {
                return None;
            }
            let name_len = u16::from_le_bytes([header[26], header[27]]) as u64;
            let extra_len = u16::from_le_bytes([header[28], header[29]]) as u64;
            let data_offset = apk.header_offset.checked_add(30)?.checked_add(name_len)?.checked_add(extra_len)?;
            lib_abis(&remote_zip_entries(http_client, url, data_offset, Some(apk.compressed_size)).await?, &mut abis);
        }
    }
    Some(abis)
}

async fn download_file(download_url: &str, fname: &str, app_string: &str, outpath: &Path, mp: Rc<MultiProgress>) {
    let mp_log = Rc::clone(&mp);
    match AsyncDownload::new(download_url, Path::new(outpath), fname).get().await {
        Ok(mut dl) => {
            let length = dl.length();
            let cb = match length {
                Some(length) => Some(progress_wrapper(mp)(fname.to_string(), length)),
                None => None,
            };

            match dl.download(&cb).await {
                Ok(_) => mp_log.suspend(|| println!("{} downloaded successfully!", fname)),
                Err(err) if matches!(err.kind(), TDSTDErrorKind::FileExists) => {
                    mp_log.println(format!("File already exists for {}. Skipping...", fname)).unwrap();
                },
                Err(err) if matches!(err.kind(), TDSTDErrorKind::PermissionDenied) => {
                    mp_log.println(format!("Permission denied when attempting to write file for {}. Skipping...", fname)).unwrap();
                },
                Err(_) => {
                    mp_log.println(format!("An error has occurred attempting to download {}.  Retry #1...", fname)).unwrap();
                    match AsyncDownload::new(download_url, Path::new(outpath), fname).download(&cb).await {
                        Ok(_) => mp_log.suspend(|| println!("{} downloaded successfully!", fname)),
                        Err(_) => {
                            mp_log.println(format!("An error has occurred attempting to download {}.  Retry #2...", fname)).unwrap();
                            match AsyncDownload::new(download_url, Path::new(outpath), fname).download(&cb).await {
                                Ok(_) => mp_log.suspend(|| println!("{} downloaded successfully!", fname)),
                                Err(_) => {
                                    mp_log.println(format!("An error has occurred attempting to download {}. Skipping...", fname)).unwrap();
                                }
                            }
                        }
                    }
                }
            }
        },
        Err(_) => {
            mp_log.println(format!("Invalid response for {}. Skipping...", app_string)).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options<'a>(pairs: &[(&'a str, &'a str)]) -> HashMap<&'a str, &'a str> {
        pairs.iter().copied().collect()
    }

    #[test]
    fn sdk_defaults_to_29_and_takes_a_numeric_override() {
        assert_eq!(sdk_header(&options(&[])), "29");
        assert_eq!(sdk_header(&options(&[("sdk", "36")])), "36");
        assert_eq!(http_headers(&options(&[("sdk", "36")]))["x-sv"], "36");
    }

    #[test]
    fn arch_header_joins_multiple_abis_with_comma_space() {
        assert_eq!(http_headers(&options(&[("arch", "x86;x86_64")]))["x-abis"], "x86, x86_64");
        assert_eq!(http_headers(&options(&[("arch", "x86; x86_64")]))["x-abis"], "x86, x86_64");
        assert_eq!(http_headers(&options(&[("arch", "arm64-v8a")]))["x-abis"], "arm64-v8a");
    }

    #[test]
    fn a_non_numeric_sdk_falls_back_to_29() {
        for bad in ["", "3x", "1000", "36\n"] {
            assert_eq!(sdk_header(&options(&[("sdk", bad)])), "29", "{bad:?}");
        }
    }

    #[test]
    fn all_variants_needs_an_explicit_true() {
        assert!(!all_variants(&options(&[])));
        assert!(!all_variants(&options(&[("all_variants", "no")])));
        assert!(all_variants(&options(&[("all_variants", "TRUE")])));
        assert!(all_variants(&options(&[("all_variants", "1")])));
    }

    /// A version record as APKPure frames it: the length-prefixed version
    /// string, its SHA-1 marker, then one descriptor per `(kind, url)`.
    fn record(version: &str, descriptors: &[(&str, &str)]) -> String {
        let mut record = format!("\u{1a}\u{0}2{}{}:({}\u{8}", char::from(version.len() as u8), version, "ab".repeat(20));
        for (kind, url) in descriptors {
            record.push_str(&format!("B\u{4}{kind}\u{fffd}\u{3}{url}\u{0}"));
        }
        record
    }

    const A: &str = "https://d.example.com/a.xapk?k=1";
    const B: &str = "https://d.example.com/b.apk?k=2";
    const C: &str = "https://d.example.com/c.xapk?k=3";
    const NEWER: &str = "https://d.example.com/newer.apk";
    const OLDER: &str = "https://d.example.com/older.apk";

    fn body() -> String {
        [
            record("1.2.4", &[("APKJ", NEWER)]),
            record("1.2.3", &[("XAPKJ", A), ("APKJ", B)]),
            record("1.2.3", &[("XAPKJ", C), ("XAPKJ", A)]),
            record("2.3", &[]),
            record("1.2.2", &[("APKJ", OLDER)]),
        ]
        .concat()
    }

    fn select(version: Option<&str>, all: bool) -> Vec<(String, String)> {
        let download = Regex::new(crate::consts::APKPURE_DOWNLOAD_URL_REGEX).unwrap();
        let marker = Regex::new(crate::consts::APKPURE_VERSION_MARKER_REGEX).unwrap();
        select_descriptors(&download, &marker, &body(), version, all)
    }

    fn urls(descriptors: Vec<(String, String)>) -> Vec<String> {
        descriptors.into_iter().map(|(_, url)| url).collect()
    }

    #[test]
    fn the_first_descriptor_of_the_version_alone_by_default() {
        assert_eq!(select(Some("1.2.3"), false), vec![("XAPKJ".to_string(), A.to_string())]);
    }

    #[test]
    fn every_distinct_descriptor_of_every_record_of_the_version_with_all_variants() {
        assert_eq!(urls(select(Some("1.2.3"), true)), vec![A, B, C]);
        assert_eq!(select(Some("1.2.3"), true)[1].0, "APKJ");
    }

    #[test]
    fn another_versions_descriptors_are_never_taken() {
        assert!(select(Some("2.3"), true).is_empty());
        assert!(select(Some("1.2"), true).is_empty());
        assert!(select(Some("9.9.9"), false).is_empty());
        assert_eq!(urls(select(Some("1.2.2"), true)), vec![OLDER]);
    }

    #[test]
    fn the_latest_version_takes_the_first_descriptor_listed() {
        assert_eq!(urls(select(None, true)), vec![NEWER]);
    }

    #[test]
    fn a_version_must_carry_its_own_length_prefix() {
        assert!(names_version("\u{0}2\u{5}1.2.3", "1.2.3"));
        assert!(!names_version("\u{0}2\u{5}1.2.3", "2.3"));
        assert!(!names_version("\u{0}2\u{6}11.2.3", "1.2.3"));
        assert!(!names_version("\u{0}2\u{0}", ""));
        let long = "1".repeat(200);
        assert!(names_version(&format!("x{long}"), &long));
    }

    #[test]
    fn several_descriptors_get_numbered_file_names() {
        assert_eq!(descriptor_file_name("p@1@arm64-v8a", "XAPKJ", 0, 1), "p@1@arm64-v8a.xapk");
        assert_eq!(descriptor_file_name("p@1", "APKJ", 1, 2), "p@1.variant2.apk");
    }

    fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for (name, data) in files {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    struct MockServer {
        base_url: String,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockServer {
        fn start(routes: Vec<(String, Vec<u8>, bool)>) -> Self {
            use std::io::{Read, Write};
            use std::net::TcpListener;
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::Arc;

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop);

            let handle = std::thread::spawn(move || {
                while let Ok((mut stream, _)) = listener.accept() {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut req = Vec::new();
                    let mut byte = [0u8; 1];
                    while !req.ends_with(b"\r\n\r\n") {
                        if stream.read_exact(&mut byte).is_err() {
                            break;
                        }
                        req.push(byte[0]);
                    }
                    let req_str = String::from_utf8_lossy(&req);
                    let path = req_str
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("");
                    let range = req_str.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("range").then(|| v.trim())
                    });

                    let Some((_, data, supports_range)) = routes.iter().find(|(p, _, _)| p == path) else {
                        let _ = write!(stream, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        continue;
                    };
                    if *supports_range {
                        if let Some(spec) = range.and_then(|r| r.strip_prefix("bytes=")) {
                            let total = data.len();
                            let (start, end) = if let Some(suffix) = spec.strip_prefix('-') {
                                let suffix_len = suffix.parse::<usize>().unwrap().min(total);
                                (total - suffix_len, total - 1)
                            } else {
                                let (s, e) = spec.split_once('-').unwrap();
                                let start = s.parse::<usize>().unwrap();
                                let end = e.parse::<usize>().unwrap().min(total - 1);
                                (start, end)
                            };
                            let slice = &data[start..=end];
                            let _ = write!(
                                stream,
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                start,
                                end,
                                total,
                                slice.len()
                            );
                            let _ = stream.write_all(slice);
                            continue;
                        }
                    }
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(data);
                }
            });

            Self {
                base_url: format!("http://{}", addr),
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self, path: &str) -> String {
            format!("{}{}", self.base_url, path)
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            use std::sync::atomic::Ordering;
            self.stop.store(true, Ordering::SeqCst);
            let addr = self.base_url.strip_prefix("http://").unwrap();
            let _ = std::net::TcpStream::connect(addr);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    async fn run_select_variants(
        body: &str,
        arch: &str,
        app_version: Option<&str>,
        all: bool,
    ) -> VariantSelection {
        let client = reqwest::Client::new();
        let download = Regex::new(crate::consts::APKPURE_DOWNLOAD_URL_REGEX).unwrap();
        let marker = Regex::new(crate::consts::APKPURE_VERSION_MARKER_REGEX).unwrap();
        let version_re = Regex::new(crate::consts::APKPURE_VERSION_REGEX).unwrap();
        select_variants(&client, &download, &marker, &version_re, body, arch, app_version, all).await
    }

    #[tokio::test]
    async fn selects_variant_matching_requested_arch_within_same_record() {
        let v7a = build_zip(&[("lib/armeabi-v7a/liba.so", b"v7a")]);
        let arm64 = build_zip(&[("lib/arm64-v8a/liba.so", b"arm64")]);
        let server = MockServer::start(vec![
            ("/v7a.apk".to_string(), v7a, true),
            ("/arm64.apk".to_string(), arm64, true),
        ]);
        let u_v7a = server.url("/v7a.apk");
        let u_arm64 = server.url("/arm64.apk");
        let body = record("2.0", &[("APKJ", &u_v7a), ("APKJ", &u_arm64)]);

        assert_eq!(
            run_select_variants(&body, "arm64-v8a", Some("2.0"), false).await,
            VariantSelection::Found(vec![("APKJ".to_string(), u_arm64.clone())], None)
        );
        // Multi-arch preference order picks arm64-v8a even though armeabi-v7a is listed first.
        assert_eq!(
            run_select_variants(&body, "arm64-v8a;armeabi-v7a", None, false).await,
            VariantSelection::Found(vec![("APKJ".to_string(), u_arm64)], None)
        );
    }

    #[tokio::test]
    async fn detects_xapk_split_and_nested_base_apk_abis() {
        let xapk_v7a = build_zip(&[("config.armeabi_v7a.apk", b"split")]);
        let xapk_arm64 = build_zip(&[("config.arm64_v8a.apk", b"split")]);
        let base_apk = build_zip(&[("lib/x86_64/libmain.so", b"x86_64")]);
        let xapk_base = build_zip(&[("com.example.app.apk", &base_apk)]);
        let server = MockServer::start(vec![
            ("/v7a.xapk".to_string(), xapk_v7a, true),
            ("/arm64.xapk".to_string(), xapk_arm64, true),
            ("/base.xapk".to_string(), xapk_base, true),
        ]);
        let u_v7a = server.url("/v7a.xapk");
        let u_arm64 = server.url("/arm64.xapk");
        let u_base = server.url("/base.xapk");
        let body = record("3.0", &[("XAPKJ", &u_v7a), ("XAPKJ", &u_arm64), ("XAPKJ", &u_base)]);

        assert_eq!(
            run_select_variants(&body, "arm64-v8a", Some("3.0"), false).await,
            VariantSelection::Found(vec![("XAPKJ".to_string(), u_arm64)], None)
        );
        assert_eq!(
            run_select_variants(&body, "x86_64", Some("3.0"), false).await,
            VariantSelection::Found(vec![("XAPKJ".to_string(), u_base)], None)
        );
    }

    #[tokio::test]
    async fn pure_java_apk_matches_any_arch() {
        let java_apk = build_zip(&[("classes.dex", b"dex")]);
        let server = MockServer::start(vec![("/java.apk".to_string(), java_apk, true)]);
        let u_java = server.url("/java.apk");
        let body = record("1.0", &[("APKJ", &u_java)]);

        assert_eq!(
            run_select_variants(&body, "x86_64", Some("1.0"), false).await,
            VariantSelection::Found(vec![("APKJ".to_string(), u_java)], None)
        );
    }

    #[tokio::test]
    async fn falls_back_to_older_version_when_unpinned_and_skips_when_pinned() {
        let v7a = build_zip(&[("lib/armeabi-v7a/liba.so", b"v7a")]);
        let arm64 = build_zip(&[("lib/arm64-v8a/liba.so", b"arm64")]);
        let server = MockServer::start(vec![
            ("/new.apk".to_string(), v7a, true),
            ("/old.apk".to_string(), arm64, true),
        ]);
        let u_new = server.url("/new.apk");
        let u_old = server.url("/old.apk");
        let body = [
            record("2.0", &[("APKJ", &u_new)]),
            record("1.9", &[("APKJ", &u_old)]),
        ]
        .concat();

        assert_eq!(
            run_select_variants(&body, "arm64-v8a", None, false).await,
            VariantSelection::Found(vec![("APKJ".to_string(), u_old)], Some("1.9".to_string()))
        );
        assert_eq!(
            run_select_variants(&body, "arm64-v8a", Some("2.0"), false).await,
            VariantSelection::NotAvailable
        );
    }

    #[tokio::test]
    async fn all_variants_filters_to_matching_arch_only() {
        let v7a = build_zip(&[("lib/armeabi-v7a/liba.so", b"v7a")]);
        let arm64_apk = build_zip(&[("lib/arm64-v8a/liba.so", b"arm64")]);
        let arm64_xapk = build_zip(&[("config.arm64_v8a.apk", b"split")]);
        let server = MockServer::start(vec![
            ("/v7a.apk".to_string(), v7a, true),
            ("/arm64.apk".to_string(), arm64_apk, true),
            ("/arm64.xapk".to_string(), arm64_xapk, true),
        ]);
        let u_v7a = server.url("/v7a.apk");
        let u_arm64_apk = server.url("/arm64.apk");
        let u_arm64_xapk = server.url("/arm64.xapk");
        let body = record(
            "4.0",
            &[("APKJ", &u_v7a), ("APKJ", &u_arm64_apk), ("XAPKJ", &u_arm64_xapk)],
        );

        assert_eq!(
            run_select_variants(&body, "arm64-v8a", Some("4.0"), true).await,
            VariantSelection::Found(
                vec![
                    ("APKJ".to_string(), u_arm64_apk),
                    ("XAPKJ".to_string(), u_arm64_xapk),
                ],
                None
            )
        );
    }

    #[tokio::test]
    async fn returns_unknown_when_server_does_not_support_range_requests() {
        let arm64 = build_zip(&[("lib/arm64-v8a/liba.so", b"arm64")]);
        let server = MockServer::start(vec![("/no_range.apk".to_string(), arm64, false)]);
        let u = server.url("/no_range.apk");
        let body = record("1.0", &[("APKJ", &u)]);

        assert_eq!(
            run_select_variants(&body, "arm64-v8a", Some("1.0"), false).await,
            VariantSelection::Unknown
        );
    }
}

pub async fn list_versions(apps: Vec<(String, Option<String>)>, options: HashMap<&str, &str>) {
    let http_client = Rc::new(reqwest::Client::new());
    let re = Rc::new(Regex::new(crate::consts::APKPURE_VERSION_REGEX).unwrap());
    let headers = http_headers(&options);
    let output_format = match options.get("output_format") {
        Some(val) if val.to_lowercase() == "json" => OutputFormat::Json,
        _ => OutputFormat::Plaintext,
    };
    let json_root = Rc::new(RefCell::new(match output_format {
        OutputFormat::Json => Some(HashMap::new()),
        _ => None,
    }));

    for app in apps {
        let (app_id, _) = app;
        let http_client = Rc::clone(&http_client);
        let re = Rc::clone(&re);
        let json_root = Rc::clone(&json_root);
        let output_format = output_format.clone();
        let headers = headers.clone();
        async move {
            if output_format.is_plaintext() {
                println!("Versions available for {} on APKPure:", app_id);
            }
            let versions_url = Url::parse(&format!("{}{}", crate::consts::APKPURE_VERSIONS_URL_FORMAT, app_id)).unwrap();
            let versions_response = http_client
                .get(versions_url)
                .headers(headers)
                .send().await.unwrap();

            match versions_response.status() {
                reqwest::StatusCode::OK => {
                    let body = versions_response.text().await.unwrap();
                    let mut versions = HashSet::new();
                    for caps in re.captures_iter(&body) {
                        if caps.len() >= 2 {
                            versions.insert(caps.get(1).unwrap().as_str().to_string());
                        }
                    }
                    let mut versions = versions.drain().collect::<Vec<String>>();
                    versions.sort();
                    match output_format {
                        OutputFormat::Plaintext => {
                            println!("| {}", versions.join(", "));
                        },
                        OutputFormat::Json => {
                            let mut app_root: HashMap<String, Vec<HashMap<String, String>>> = HashMap::new();
                            app_root.insert("available_versions".to_string(), versions.into_iter().map(|v| {
                                let mut version_map = HashMap::new();
                                version_map.insert("version".to_string(), v);
                                version_map
                            }).collect());
                            json_root.borrow_mut().as_mut().unwrap().insert(app_id.to_string(), json!(app_root));
                        },
                    }
                }
                _ => {
                    match output_format {
                        OutputFormat::Plaintext => {
                            eprintln!("| Invalid app response for {}. Skipping...", app_id);
                        },
                        OutputFormat::Json => {
                            let mut app_root = HashMap::new();
                            app_root.insert("error".to_string(), "Invalid app response.".to_string());
                            json_root.borrow_mut().as_mut().unwrap().insert(app_id.to_string(), json!(app_root));
                        },
                    }
                }
            }
        }.await;
    }
    if output_format.is_json() {
        println!("{{\"source\":\"APKPure\",\"apps\":{}}}", json!(*json_root));
    };
}
