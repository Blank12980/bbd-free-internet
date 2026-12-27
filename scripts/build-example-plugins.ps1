param(
    [string]$OutDir = "dev/plugins-dist",
    [switch]$Sign
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot
try {
    $targets = & rustup target list --installed
    if ($targets -notcontains "wasm32-unknown-unknown") {
        Write-Host "Installing wasm32-unknown-unknown Rust target..."
        & rustup target add wasm32-unknown-unknown
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to install wasm32-unknown-unknown target"
        }
    }

    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

    $KeyPath = Join-Path $OutDir "dev-signer.pkcs8"
    $PubPath = Join-Path $OutDir "dev-signer.pub.hex"
    if ($Sign -and (-not (Test-Path $KeyPath))) {
        & cargo run -p bootfi-plugin-host --bin bootfi-plugin-cli -- keygen --priv $KeyPath --pub $PubPath
        if ($LASTEXITCODE -ne 0) { throw "keygen failed" }
    }

    $Plugins = @(
        @{ Crate = "xor-obfs-plugin"; Wasm = "xor_obfs_plugin.wasm"; Out = "xor-obfs-plugin.bfplug"; Manifest = "examples/plugins/xor-obfs-plugin/manifest.json" },
        @{ Crate = "smart-route-plugin"; Wasm = "smart_route_plugin.wasm"; Out = "smart-route-plugin.bfplug"; Manifest = "examples/plugins/smart-route-plugin/manifest.json" }
    )

    foreach ($P in $Plugins) {
        Write-Host "=== Building $($P.Crate) for wasm32-unknown-unknown ==="
        & cargo build --release -p $P.Crate --target wasm32-unknown-unknown
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed for $($P.Crate)" }
        $WasmFile = Join-Path $RepoRoot "target/wasm32-unknown-unknown/release/$($P.Wasm)"
        $BundleOut = Join-Path $OutDir $P.Out
        $PackArgs = @("run", "-p", "bootfi-plugin-host", "--bin", "bootfi-plugin-cli", "--", "pack",
            "--manifest", $P.Manifest,
            "--wasm", $WasmFile,
            "--out", $BundleOut)
        if ($Sign) {
            $PackArgs += @("--key", $KeyPath)
        }
        & cargo @PackArgs
        if ($LASTEXITCODE -ne 0) { throw "pack failed for $($P.Crate)" }
    }
    Write-Host "Example plugins built into $OutDir"
} finally {
    Pop-Location
}
