use base64::Engine as _;
use bootfi_plugin_api::{
    canonical_manifest_json, required_capability_for_import, validate_manifest, PluginBundle,
    PluginCapability, PluginError, PluginHookKind, PluginManifest, PluginTrustPolicy,
    PluginTrustStatus, EXPORT_ABI_VERSION, EXPORT_ALLOC, EXPORT_DEALLOC, EXPORT_INIT,
    EXPORT_INVOKE, EXPORT_MANIFEST, EXPORT_MEMORY, EXPORT_PACKET_INBOUND, EXPORT_PACKET_OUTBOUND,
    EXPORT_STREAM_CLOSE, EXPORT_STREAM_INBOUND, EXPORT_STREAM_OPEN, EXPORT_STREAM_OUTBOUND,
    EXPORT_TRANSPORT_CLOSE, EXPORT_TRANSPORT_DIAL, EXPORT_TRANSPORT_RECV,
    EXPORT_TRANSPORT_RECV_DGRAM, EXPORT_TRANSPORT_SEND, EXPORT_TRANSPORT_SEND_DGRAM,
    MAX_PLUGIN_WASM_BYTES, PLUGIN_ABI_VERSION, PLUGIN_BUNDLE_FORMAT, PLUGIN_SIGNATURE_DOMAIN,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmi::core::ValType;
use wasmi::{Config as WasmConfig, Engine, ExternType, Module};

/// Verified bundle ready for WASM compilation and sandbox instantiation.
#[derive(Debug, Clone)]
pub struct VerifiedPluginBundle {
    pub manifest: PluginManifest,
    pub wasm_bytes: Vec<u8>,
    pub wasm_sha256_hex: String,
    pub bundle_sha256_hex: String,
    pub trust_status: PluginTrustStatus,
}

/// Static inspection summary safe to return across JNI and CLI without executing guest code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInspectionReport {
    pub ok: bool,
    pub plugin_id: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub author: Option<String>,
    pub description: Option<String>,
    pub license: Option<String>,
    pub abi_version: Option<u32>,
    pub wasm_size_bytes: usize,
    pub wasm_sha256_hex: Option<String>,
    pub bundle_sha256_hex: Option<String>,
    pub capabilities: Vec<PluginCapability>,
    pub hooks: Vec<PluginHookKind>,
    pub declared_imports: Vec<String>,
    pub trust_status: PluginTrustStatus,
    pub manifest: Option<PluginManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Computes `b"bootfi-plugin-v1\0" || sha256(canonical_manifest_json) || sha256(wasm_bytes)`.
pub fn canonical_signing_payload(
    manifest: &PluginManifest,
    wasm_bytes: &[u8],
) -> Result<Vec<u8>, PluginError> {
    let canonical_json = canonical_manifest_json(manifest)?;
    let manifest_digest = Sha256::digest(canonical_json.as_bytes());
    let wasm_digest = Sha256::digest(wasm_bytes);
    let mut payload = Vec::with_capacity(PLUGIN_SIGNATURE_DOMAIN.len() + 64);
    payload.extend_from_slice(PLUGIN_SIGNATURE_DOMAIN);
    payload.extend_from_slice(&manifest_digest);
    payload.extend_from_slice(&wasm_digest);
    Ok(payload)
}

/// Generates a fresh Ed25519 PKCS#8 private key and 64-char hex public key.
pub fn generate_ed25519_keypair() -> Result<(Vec<u8>, String), PluginError> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|e| PluginError::SignatureInvalid(format!("Ed25519 keygen failed: {e}")))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|e| PluginError::SignatureInvalid(format!("Ed25519 parse failed: {e}")))?;
    let pubkey_hex = hex::encode(kp.public_key().as_ref());
    Ok((pkcs8.as_ref().to_vec(), pubkey_hex))
}

fn validate_raw_wasm_bytes(wasm_bytes: &[u8]) -> Result<String, PluginError> {
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_PLUGIN_WASM_BYTES {
        return Err(PluginError::InvalidBundle(format!(
            "WASM payload size {} out of bounds (1..={MAX_PLUGIN_WASM_BYTES})",
            wasm_bytes.len()
        )));
    }
    if wasm_bytes.len() < 8 || &wasm_bytes[..4] != b"\0asm" {
        return Err(PluginError::InvalidBundle(
            "WASM binary missing magic header".to_string(),
        ));
    }
    Ok(hex::encode(Sha256::digest(wasm_bytes)))
}

/// Builds an unsigned `.bfplug` bundle with canonical `wasm_sha256_hex` populated.
pub fn pack_unsigned_plugin_bundle(
    mut manifest: PluginManifest,
    wasm_bytes: &[u8],
) -> Result<PluginBundle, PluginError> {
    manifest.wasm_sha256_hex = validate_raw_wasm_bytes(wasm_bytes)?;
    validate_manifest(&manifest)?;
    Ok(PluginBundle {
        format: PLUGIN_BUNDLE_FORMAT.to_string(),
        manifest,
        wasm_base64: base64::engine::general_purpose::STANDARD.encode(wasm_bytes),
        signature_hex: None,
        signer_pubkey_hex: None,
    })
}

/// Signs both canonical manifest JSON and raw WASM bytes into a verifiable `.bfplug` bundle.
pub fn sign_plugin_bundle(
    mut manifest: PluginManifest,
    wasm_bytes: &[u8],
    pkcs8_bytes: &[u8],
) -> Result<PluginBundle, PluginError> {
    manifest.wasm_sha256_hex = validate_raw_wasm_bytes(wasm_bytes)?;
    validate_manifest(&manifest)?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8_bytes)
        .map_err(|e| PluginError::SignatureInvalid(format!("invalid Ed25519 PKCS#8 key: {e}")))?;
    let payload = canonical_signing_payload(&manifest, wasm_bytes)?;
    let sig = kp.sign(&payload);
    Ok(PluginBundle {
        format: PLUGIN_BUNDLE_FORMAT.to_string(),
        manifest,
        wasm_base64: base64::engine::general_purpose::STANDARD.encode(wasm_bytes),
        signature_hex: Some(hex::encode(sig.as_ref())),
        signer_pubkey_hex: Some(hex::encode(kp.public_key().as_ref())),
    })
}

/// Computes the canonical tamper-evident SHA-256 hex digest covering both manifest and WASM bytes.
pub fn compute_bundle_sha256_hex(bundle: &PluginBundle) -> Result<String, PluginError> {
    let wasm_bytes = decode_bundle_wasm(bundle)?;
    let payload = canonical_signing_payload(&bundle.manifest, &wasm_bytes)?;
    Ok(hex::encode(Sha256::digest(&payload)))
}

fn decode_bundle_wasm(bundle: &PluginBundle) -> Result<Vec<u8>, PluginError> {
    let trimmed = bundle.wasm_base64.trim();
    if trimmed.is_empty() || trimmed.len() > (MAX_PLUGIN_WASM_BYTES * 4) / 3 + 32 {
        return Err(PluginError::InvalidBundle(
            "wasm_base64 is empty or exceeds size ceiling".to_string(),
        ));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| PluginError::InvalidBundle(format!("invalid wasm_base64: {e}")))?;
    let _ = validate_raw_wasm_bytes(&bytes)?;
    Ok(bytes)
}

/// Verifies bundle format, manifest schema, WASM hash binding, and Ed25519/dev trust policy.
pub fn verify_plugin_bundle(
    bundle: &PluginBundle,
    trust: &PluginTrustPolicy,
) -> Result<VerifiedPluginBundle, PluginError> {
    if bundle.format != PLUGIN_BUNDLE_FORMAT {
        return Err(PluginError::InvalidBundle(format!(
            "unsupported bundle format '{}', expected '{PLUGIN_BUNDLE_FORMAT}'",
            bundle.format
        )));
    }
    validate_manifest(&bundle.manifest)?;
    let wasm_bytes = decode_bundle_wasm(bundle)?;
    let wasm_sha256_hex = hex::encode(Sha256::digest(&wasm_bytes));
    if !bundle.manifest.wasm_sha256_hex.is_empty()
        && !bundle
            .manifest
            .wasm_sha256_hex
            .eq_ignore_ascii_case(&wasm_sha256_hex)
    {
        return Err(PluginError::SignatureInvalid(
            "manifest wasm_sha256_hex does not match decoded WASM bytes".to_string(),
        ));
    }

    let payload = canonical_signing_payload(&bundle.manifest, &wasm_bytes)?;
    let bundle_sha256_hex = hex::encode(Sha256::digest(&payload));

    let trust_status = match bundle
        .signature_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sig_hex) => {
            let sig_bytes = hex::decode(sig_hex).map_err(|e| {
                PluginError::SignatureInvalid(format!("invalid signature hex: {e}"))
            })?;
            if sig_bytes.len() != 64 {
                return Err(PluginError::SignatureInvalid(
                    "Ed25519 signature must be 64 bytes".to_string(),
                ));
            }
            let mut matched_pk: Option<String> = None;
            let mut trusted_hint_matched = false;
            for pk_hex in &trust.trusted_signer_pubkeys_hex {
                let trimmed = pk_hex.trim();
                let Ok(pk_bytes) = hex::decode(trimmed) else {
                    tracing::warn!(pubkey = %trimmed, "ignoring invalid hex entry in trusted_signer_pubkeys_hex");
                    continue;
                };
                if pk_bytes.len() != 32 {
                    tracing::warn!(
                        pubkey_len = pk_bytes.len(),
                        "ignoring non-32-byte entry in trusted_signer_pubkeys_hex"
                    );
                    continue;
                }
                if let Some(hint) = bundle
                    .signer_pubkey_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !hint.eq_ignore_ascii_case(trimmed) {
                        continue;
                    }
                    trusted_hint_matched = true;
                }
                let key = UnparsedPublicKey::new(&ED25519, &pk_bytes);
                if key.verify(&payload, &sig_bytes).is_ok() {
                    matched_pk = Some(trimmed.to_ascii_lowercase());
                    break;
                }
            }
            if let Some(signer_pubkey_hex) = matched_pk {
                PluginTrustStatus::VerifiedSigned { signer_pubkey_hex }
            } else if trusted_hint_matched {
                return Err(PluginError::SignatureInvalid(
                    "Ed25519 signature verification failed for trusted signer".to_string(),
                ));
            } else {
                return Err(PluginError::Untrusted(
                    "signature does not match any trusted Ed25519 signer key".to_string(),
                ));
            }
        }
        None => {
            if trust.allow_unsigned_dev
                && trust
                    .pinned_dev_sha256_hex
                    .iter()
                    .any(|p| p.trim().eq_ignore_ascii_case(&bundle_sha256_hex))
            {
                PluginTrustStatus::UnsignedDevPinned {
                    bundle_sha256_hex: bundle_sha256_hex.clone(),
                }
            } else {
                return Err(PluginError::Untrusted(
                    "unsigned plugin rejected (enable dev unsigned mode and pin bundle SHA-256)"
                        .to_string(),
                ));
            }
        }
    };

    Ok(VerifiedPluginBundle {
        manifest: bundle.manifest.clone(),
        wasm_bytes,
        wasm_sha256_hex,
        bundle_sha256_hex,
        trust_status,
    })
}

/// Validates exact WASM ABI v1 export types/signatures for mandatory exports, optional exports
/// (when present), and exports required by every hook declared in `manifest.hooks`.
pub(crate) fn validate_module_abi_exports(
    module: &Module,
    manifest: &PluginManifest,
) -> Result<(), PluginError> {
    let exports: std::collections::HashMap<&str, ExternType> = module
        .exports()
        .map(|e| (e.name(), e.ty().clone()))
        .collect();

    match exports.get(EXPORT_MEMORY) {
        Some(ExternType::Memory(_)) => {}
        _ => {
            return Err(PluginError::AbiMismatch(format!(
                "WASM module missing exported memory '{EXPORT_MEMORY}'"
            )));
        }
    }

    let check_func = |name: &str,
                      expected_params: &[ValType],
                      expected_results: &[ValType],
                      required: bool|
     -> Result<(), PluginError> {
        match exports.get(name) {
            None if !required => Ok(()),
            None => Err(PluginError::AbiMismatch(format!(
                "WASM module missing required ABI v{PLUGIN_ABI_VERSION} export '{name}'"
            ))),
            Some(ExternType::Func(ft)) => {
                if ft.params() != expected_params || ft.results() != expected_results {
                    Err(PluginError::AbiMismatch(format!(
                        "WASM export '{name}' has incompatible signature {:?} -> {:?}, expected {:?} -> {:?}",
                        ft.params(),
                        ft.results(),
                        expected_params,
                        expected_results
                    )))
                } else {
                    Ok(())
                }
            }
            Some(_) => Err(PluginError::AbiMismatch(format!(
                "WASM export '{name}' must be a function"
            ))),
        }
    };

    use ValType::{I32, I64};
    check_func(EXPORT_ABI_VERSION, &[], &[I32], true)?;
    check_func(EXPORT_ALLOC, &[I32], &[I32], true)?;
    check_func(EXPORT_DEALLOC, &[I32, I32], &[], true)?;
    check_func(EXPORT_MANIFEST, &[], &[I64], false)?;
    check_func(EXPORT_INIT, &[I32, I32], &[I32], false)?;

    for hook in &manifest.hooks {
        match hook {
            PluginHookKind::StreamTransform => {
                check_func(EXPORT_STREAM_OPEN, &[I32, I32], &[I32], true)?;
                check_func(EXPORT_STREAM_OUTBOUND, &[I32, I32, I32], &[I64], true)?;
                check_func(EXPORT_STREAM_INBOUND, &[I32, I32, I32], &[I64], true)?;
                check_func(EXPORT_STREAM_CLOSE, &[I32], &[], true)?;
            }
            PluginHookKind::PacketFilter => {
                check_func(EXPORT_PACKET_OUTBOUND, &[I32, I32, I32, I32], &[I64], true)?;
                check_func(EXPORT_PACKET_INBOUND, &[I32, I32, I32, I32], &[I64], true)?;
            }
            PluginHookKind::TransportTcp => {
                check_func(EXPORT_TRANSPORT_DIAL, &[I32, I32], &[I32], true)?;
                check_func(EXPORT_TRANSPORT_SEND, &[I32, I32, I32], &[I32], true)?;
                check_func(EXPORT_TRANSPORT_RECV, &[I32, I32], &[I64], true)?;
                check_func(EXPORT_TRANSPORT_CLOSE, &[I32], &[], true)?;
            }
            PluginHookKind::TransportUdp => {
                check_func(EXPORT_TRANSPORT_DIAL, &[I32, I32], &[I32], true)?;
                check_func(EXPORT_TRANSPORT_SEND_DGRAM, &[I32, I32, I32], &[I32], true)?;
                check_func(EXPORT_TRANSPORT_RECV_DGRAM, &[I32, I32], &[I64], true)?;
                check_func(EXPORT_TRANSPORT_CLOSE, &[I32], &[], true)?;
            }
            PluginHookKind::StrategyProvider
            | PluginHookKind::PolicyHook
            | PluginHookKind::DnsHook
            | PluginHookKind::DiagnosticProbe
            | PluginHookKind::AutoTuneAdvisor
            | PluginHookKind::SubscriptionParser
            | PluginHookKind::EventObserver => {
                check_func(EXPORT_INVOKE, &[I32, I32, I32], &[I64], true)?;
            }
        }
    }
    Ok(())
}

/// Inspects a `.bfplug` bundle statically (manifest, trust, WASM compilation, import allowlist,
/// required ABI exports) without executing any guest instructions.
pub fn inspect_plugin_bundle(
    bundle: &PluginBundle,
    trust: &PluginTrustPolicy,
) -> PluginInspectionReport {
    let manifest_opt = Some(bundle.manifest.clone());
    let base_err = |msg: String, trust_status: PluginTrustStatus| PluginInspectionReport {
        ok: false,
        plugin_id: Some(bundle.manifest.id.clone()),
        name: Some(bundle.manifest.name.clone()),
        version: Some(bundle.manifest.version.clone()),
        author: Some(bundle.manifest.author.clone()),
        description: Some(bundle.manifest.description.clone()),
        license: Some(bundle.manifest.license.clone()),
        abi_version: Some(bundle.manifest.abi_version),
        wasm_size_bytes: 0,
        wasm_sha256_hex: None,
        bundle_sha256_hex: None,
        capabilities: bundle.manifest.capabilities.clone(),
        hooks: bundle.manifest.hooks.clone(),
        declared_imports: Vec::new(),
        trust_status,
        manifest: manifest_opt.clone(),
        error: Some(msg),
    };

    if bundle.format != PLUGIN_BUNDLE_FORMAT {
        return base_err(
            format!(
                "unsupported bundle format '{}', expected '{PLUGIN_BUNDLE_FORMAT}'",
                bundle.format
            ),
            PluginTrustStatus::Untrusted {
                reason: "invalid bundle format".to_string(),
            },
        );
    }
    if let Err(e) = validate_manifest(&bundle.manifest) {
        return base_err(
            e.to_string(),
            PluginTrustStatus::Untrusted {
                reason: "invalid manifest".to_string(),
            },
        );
    }
    let wasm_bytes = match decode_bundle_wasm(bundle) {
        Ok(b) => b,
        Err(e) => {
            return base_err(
                e.to_string(),
                PluginTrustStatus::Untrusted {
                    reason: "invalid wasm payload".to_string(),
                },
            );
        }
    };
    let wasm_sha256_hex = hex::encode(Sha256::digest(&wasm_bytes));
    let bundle_sha256_hex = canonical_signing_payload(&bundle.manifest, &wasm_bytes)
        .map(|p| hex::encode(Sha256::digest(&p)))
        .unwrap_or_default();

    let trust_status = match verify_plugin_bundle(bundle, trust) {
        Ok(v) => v.trust_status,
        Err(e) => PluginTrustStatus::Untrusted {
            reason: e.to_string(),
        },
    };

    let mut wasm_cfg = WasmConfig::default();
    wasm_cfg.consume_fuel(true);
    wasm_cfg.wasm_multi_memory(false);
    let engine = Engine::new(&wasm_cfg);
    let module = match Module::new(&engine, &wasm_bytes) {
        Ok(m) => m,
        Err(e) => {
            return PluginInspectionReport {
                ok: false,
                plugin_id: Some(bundle.manifest.id.clone()),
                name: Some(bundle.manifest.name.clone()),
                version: Some(bundle.manifest.version.clone()),
                author: Some(bundle.manifest.author.clone()),
                description: Some(bundle.manifest.description.clone()),
                license: Some(bundle.manifest.license.clone()),
                abi_version: Some(bundle.manifest.abi_version),
                wasm_size_bytes: wasm_bytes.len(),
                wasm_sha256_hex: Some(wasm_sha256_hex),
                bundle_sha256_hex: Some(bundle_sha256_hex),
                capabilities: bundle.manifest.capabilities.clone(),
                hooks: bundle.manifest.hooks.clone(),
                declared_imports: Vec::new(),
                trust_status,
                manifest: manifest_opt,
                error: Some(format!("WASM compile failed: {e}")),
            };
        }
    };

    let mut declared_imports = Vec::new();
    let mut cap_err: Option<String> = None;
    for imp in module.imports() {
        let label = format!("{}.{}", imp.module(), imp.name());
        declared_imports.push(label.clone());
        match required_capability_for_import(imp.module(), imp.name()) {
            Some(req_cap) => {
                if !bundle.manifest.has_capability(req_cap) {
                    cap_err = Some(format!(
                        "import '{label}' requires capability '{req_cap:?}' not declared in manifest"
                    ));
                    break;
                }
            }
            None => {
                cap_err = Some(format!("unauthorized WASM import '{label}'"));
                break;
            }
        }
    }

    if cap_err.is_none() {
        if let Err(e) = validate_module_abi_exports(&module, &bundle.manifest) {
            cap_err = Some(e.to_string());
        }
    }

    let trusted = !matches!(trust_status, PluginTrustStatus::Untrusted { .. });
    let ok = cap_err.is_none() && trusted;
    PluginInspectionReport {
        ok,
        plugin_id: Some(bundle.manifest.id.clone()),
        name: Some(bundle.manifest.name.clone()),
        version: Some(bundle.manifest.version.clone()),
        author: Some(bundle.manifest.author.clone()),
        description: Some(bundle.manifest.description.clone()),
        license: Some(bundle.manifest.license.clone()),
        abi_version: Some(bundle.manifest.abi_version),
        wasm_size_bytes: wasm_bytes.len(),
        wasm_sha256_hex: Some(wasm_sha256_hex),
        bundle_sha256_hex: Some(bundle_sha256_hex),
        capabilities: bundle.manifest.capabilities.clone(),
        hooks: bundle.manifest.hooks.clone(),
        declared_imports,
        trust_status,
        manifest: manifest_opt,
        error: cap_err,
    }
}
