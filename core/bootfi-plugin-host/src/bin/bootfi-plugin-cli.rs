use bootfi_plugin_api::{PluginBundle, PluginManifest, PluginTrustPolicy, MAX_PLUGIN_WASM_BYTES};
use bootfi_plugin_host::{
    generate_ed25519_keypair, inspect_plugin_bundle, pack_unsigned_plugin_bundle,
    sign_plugin_bundle, sign_telemetry_manifest, verify_plugin_bundle, verify_telemetry_manifest,
    TelemetryManifestDocument,
};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::process::ExitCode;

const MAX_MANIFEST_FILE_BYTES: u64 = 512 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 8 * 1024;
const MAX_BUNDLE_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn print_usage() {
    eprintln!(
        "Usage:
  bootfi-plugin-cli keygen --priv <key.pkcs8> --pub <key.pub.hex>
  bootfi-plugin-cli pack --manifest <manifest.json> --wasm <plugin.wasm> --out <plugin.bfplug> [--key <key.pkcs8>]
  bootfi-plugin-cli verify --bundle <plugin.bfplug> [--pub-hex <hex>]... [--allow-unsigned-dev] [--pin-sha256 <hex>]...
  bootfi-plugin-cli inspect --bundle <plugin.bfplug> [--pub-hex <hex>]... [--allow-unsigned-dev] [--pin-sha256 <hex>]...
  bootfi-plugin-cli sign-manifest --manifest <telemetry-config.json> --key <key.pkcs8> [--out <path>]
  bootfi-plugin-cli verify-manifest --manifest <telemetry-config.json> --pub-hex <hex>..."
    );
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos + 1).cloned()
}

fn flag_values(args: &[String], flag: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            out.push(val.clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_bounded_bytes(path: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("stat {path}: {e}"))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "file {path} ({} bytes) exceeds limit ({max_bytes} bytes)",
            meta.len()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {path}: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("file {path} exceeds limit ({max_bytes} bytes)"));
    }
    Ok(buf)
}

fn read_bounded_string(path: &str, max_bytes: u64) -> Result<String, String> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {path}: {e}"))
}

fn parse_trust_policy(rest: &[String]) -> Result<PluginTrustPolicy, String> {
    let mut trust = PluginTrustPolicy {
        allow_unsigned_dev: has_flag(rest, "--allow-unsigned-dev"),
        trusted_signer_pubkeys_hex: Vec::new(),
        pinned_dev_sha256_hex: Vec::new(),
    };
    for pk in flag_values(rest, "--pub-hex")? {
        let trimmed = pk.trim();
        if !is_hex64(trimmed) {
            return Err(format!("invalid --pub-hex '{pk}': expected 64 hex chars"));
        }
        trust.trusted_signer_pubkeys_hex.push(trimmed.to_string());
    }
    for pin in flag_values(rest, "--pin-sha256")? {
        let trimmed = pin.trim();
        if !is_hex64(trimmed) {
            return Err(format!(
                "invalid --pin-sha256 '{pin}': expected 64 hex chars"
            ));
        }
        trust.pinned_dev_sha256_hex.push(trimmed.to_string());
    }
    Ok(trust)
}

fn write_private_key(path: &str, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("open {path}: {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("write {path}: {e}"))?;
        let mut perms = file
            .metadata()
            .map_err(|e| format!("stat {path}: {e}"))?
            .permissions();
        perms.set_mode(0o600);
        fs::set_permissions(path, perms).map_err(|e| format!("chmod 0600 {path}: {e}"))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|e| format!("write {path}: {e}"))
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match cmd {
        "keygen" => {
            let priv_path =
                flag_value(rest, "--priv").ok_or_else(|| "missing --priv <path>".to_string())?;
            let pub_path =
                flag_value(rest, "--pub").ok_or_else(|| "missing --pub <path>".to_string())?;
            let (pkcs8, pub_hex) = generate_ed25519_keypair().map_err(|e| e.to_string())?;
            write_private_key(&priv_path, &pkcs8)?;
            fs::write(&pub_path, format!("{pub_hex}\n"))
                .map_err(|e| format!("write {pub_path}: {e}"))?;
            println!("Generated Ed25519 keypair: pubkey={pub_hex}");
            Ok(())
        }
        "pack" => {
            let manifest_path = flag_value(rest, "--manifest")
                .ok_or_else(|| "missing --manifest <path>".to_string())?;
            let wasm_path =
                flag_value(rest, "--wasm").ok_or_else(|| "missing --wasm <path>".to_string())?;
            let out_path =
                flag_value(rest, "--out").ok_or_else(|| "missing --out <path>".to_string())?;
            let manifest_raw = read_bounded_string(&manifest_path, MAX_MANIFEST_FILE_BYTES)?;
            let manifest: PluginManifest = serde_json::from_str(&manifest_raw)
                .map_err(|e| format!("parse manifest JSON: {e}"))?;
            let wasm_bytes = read_bounded_bytes(&wasm_path, MAX_PLUGIN_WASM_BYTES as u64)?;
            let bundle = if let Some(key_path) = flag_value(rest, "--key") {
                let pkcs8 = read_bounded_bytes(&key_path, MAX_KEY_FILE_BYTES)?;
                sign_plugin_bundle(manifest, &wasm_bytes, &pkcs8).map_err(|e| e.to_string())?
            } else {
                pack_unsigned_plugin_bundle(manifest, &wasm_bytes).map_err(|e| e.to_string())?
            };
            let json = serde_json::to_string_pretty(&bundle)
                .map_err(|e| format!("serialize bundle: {e}"))?;
            fs::write(&out_path, json).map_err(|e| format!("write {out_path}: {e}"))?;
            let mode = if bundle.signature_hex.is_some() {
                "signed"
            } else {
                "unsigned"
            };
            println!(
                "Packed {mode} bundle '{id}' -> {out_path} (wasm_sha256={sha})",
                id = bundle.manifest.id,
                sha = bundle.manifest.wasm_sha256_hex
            );
            Ok(())
        }
        "verify" => {
            let bundle_path = flag_value(rest, "--bundle")
                .ok_or_else(|| "missing --bundle <path>".to_string())?;
            let raw = read_bounded_string(&bundle_path, MAX_BUNDLE_FILE_BYTES)?;
            let bundle: PluginBundle =
                serde_json::from_str(&raw).map_err(|e| format!("parse bundle JSON: {e}"))?;
            let trust = parse_trust_policy(rest)?;
            let verified = verify_plugin_bundle(&bundle, &trust).map_err(|e| e.to_string())?;
            println!(
                "VERIFIED id={} version={} bundle_sha256={} trust={:?}",
                verified.manifest.id,
                verified.manifest.version,
                verified.bundle_sha256_hex,
                verified.trust_status
            );
            Ok(())
        }
        "inspect" => {
            let bundle_path = flag_value(rest, "--bundle")
                .ok_or_else(|| "missing --bundle <path>".to_string())?;
            let raw = read_bounded_string(&bundle_path, MAX_BUNDLE_FILE_BYTES)?;
            let bundle: PluginBundle =
                serde_json::from_str(&raw).map_err(|e| format!("parse bundle JSON: {e}"))?;
            let trust = parse_trust_policy(rest)?;
            let report = inspect_plugin_bundle(&bundle, &trust);
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("serialize report: {e}"))?;
            println!("{json}");
            if report.ok {
                Ok(())
            } else {
                Err(report
                    .error
                    .unwrap_or_else(|| "inspection failed".to_string()))
            }
        }
        "sign-manifest" => {
            let manifest_path = flag_value(rest, "--manifest")
                .ok_or_else(|| "missing --manifest <path>".to_string())?;
            let key_path =
                flag_value(rest, "--key").ok_or_else(|| "missing --key <path>".to_string())?;
            let out_path = flag_value(rest, "--out").unwrap_or_else(|| manifest_path.clone());
            let raw = read_bounded_string(&manifest_path, MAX_MANIFEST_FILE_BYTES)?;
            let mut doc: TelemetryManifestDocument =
                serde_json::from_str(&raw).map_err(|e| format!("parse telemetry manifest: {e}"))?;
            let pkcs8 = read_bounded_bytes(&key_path, MAX_KEY_FILE_BYTES)?;
            let pub_hex = sign_telemetry_manifest(&mut doc, &pkcs8).map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&doc)
                .map_err(|e| format!("serialize telemetry manifest: {e}"))?;
            fs::write(&out_path, format!("{json}\n"))
                .map_err(|e| format!("write {out_path}: {e}"))?;
            println!("Signed telemetry manifest -> {out_path} (pubkey={pub_hex})");
            Ok(())
        }
        "verify-manifest" => {
            let manifest_path = flag_value(rest, "--manifest")
                .ok_or_else(|| "missing --manifest <path>".to_string())?;
            let pub_keys = flag_values(rest, "--pub-hex")?;
            if pub_keys.is_empty() {
                return Err("missing at least one --pub-hex <hex>".to_string());
            }
            for pk in &pub_keys {
                if !is_hex64(pk.trim()) {
                    return Err(format!("invalid --pub-hex '{pk}': expected 64 hex chars"));
                }
            }
            let raw = read_bounded_string(&manifest_path, MAX_MANIFEST_FILE_BYTES)?;
            let doc: TelemetryManifestDocument =
                serde_json::from_str(&raw).map_err(|e| format!("parse telemetry manifest: {e}"))?;
            let matched = verify_telemetry_manifest(&doc, &pub_keys).map_err(|e| e.to_string())?;
            println!(
                "VERIFIED telemetry manifest schema={} pubkey={matched}",
                doc.schema
            );
            Ok(())
        }
        _ => {
            print_usage();
            Err("unknown or missing command".to_string())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
