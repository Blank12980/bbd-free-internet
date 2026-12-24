param(
    [string]$AndroidSdkRoot = $(if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { "$env:LOCALAPPDATA\Android\Sdk" }),
    [string]$NdkVersion = "27.2.12479018",
    [string[]]$Abis = @("arm64-v8a", "x86_64", "armeabi-v7a"),
    [switch]$DebugBuild
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$NdkRoot = Join-Path $AndroidSdkRoot "ndk\$NdkVersion"
$ToolchainBin = Join-Path $NdkRoot "toolchains\llvm\prebuilt\windows-x86_64\bin"

if (-not (Test-Path $ToolchainBin)) {
    throw "Android NDK toolchain not found at: $ToolchainBin"
}

$ReadElf = Join-Path $ToolchainBin "llvm-readelf.exe"
$ArBin = Join-Path $ToolchainBin "llvm-ar.exe"

$TargetMap = @{
    "arm64-v8a" = @{
        Triple = "aarch64-linux-android"
        Cc     = (Join-Path $ToolchainBin "aarch64-linux-android29-clang.cmd")
        EnvKey = "AARCH64_LINUX_ANDROID"
        Check16K = $true
    }
    "x86_64" = @{
        Triple = "x86_64-linux-android"
        Cc     = (Join-Path $ToolchainBin "x86_64-linux-android29-clang.cmd")
        EnvKey = "X86_64_LINUX_ANDROID"
        Check16K = $true
    }
    "armeabi-v7a" = @{
        Triple = "armv7-linux-androideabi"
        Cc     = (Join-Path $ToolchainBin "armv7a-linux-androideabi29-clang.cmd")
        EnvKey = "ARMV7_LINUX_ANDROIDEABI"
        Check16K = $false
    }
}

$ProfileDir = if ($DebugBuild) { "debug" } else { "release" }
$JniLibsBase = Join-Path $RepoRoot "android\app\src\main\jniLibs"

Push-Location $RepoRoot
try {
foreach ($Abi in $Abis) {
    $Info = $TargetMap[$Abi]
    if (-not $Info) {
        throw "Unsupported ABI: $Abi"
    }
    $Triple = $Info.Triple
    $Cc = $Info.Cc
    $EnvKey = $Info.EnvKey

    Write-Host "=== Building bootfi-jni ($ProfileDir) for $Abi ($Triple) ==="
    Set-Item -Path "Env:CC_$Triple" -Value $Cc
    Set-Item -Path "Env:AR_$Triple" -Value $ArBin
    Set-Item -Path "Env:CARGO_TARGET_${EnvKey}_LINKER" -Value $Cc
    Set-Item -Path "Env:CARGO_TARGET_${EnvKey}_AR" -Value $ArBin

    $ManifestPath = Join-Path $RepoRoot "Cargo.toml"
    $CargoArgs = @("build", "--manifest-path", $ManifestPath, "-p", "bootfi-jni", "--target", $Triple)
    if (-not $DebugBuild) {
        $CargoArgs += "--release"
    }

    & cargo @CargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Cargo build failed for $Triple"
    }

    $BuiltSo = Join-Path $RepoRoot "target\$Triple\$ProfileDir\libbootfi_jni.so"
    if (-not (Test-Path $BuiltSo)) {
        throw "Expected native library not found at: $BuiltSo"
    }

    $DestDir = Join-Path $JniLibsBase $Abi
    New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
    $DestSo = Join-Path $DestDir "libbootfi_jni.so"
    Copy-Item -Force $BuiltSo $DestSo

    if ($Info.Check16K -and (Test-Path $ReadElf)) {
        $ReadElfOut = & $ReadElf -l $DestSo
        if ($LASTEXITCODE -ne 0) {
            throw "llvm-readelf failed for $DestSo (exit code $LASTEXITCODE)"
        }
        $LoadLines = @($ReadElfOut | Select-String "^\s*LOAD\s+")
        if ($LoadLines.Count -eq 0) {
            throw "16 KB ELF alignment check FAILED for $DestSo`: no LOAD segments found"
        }
        foreach ($Match in $LoadLines) {
            if ($Match.Line -notmatch "0x([0-9a-fA-F]+)\s*$") {
                throw "16 KB ELF alignment check FAILED for $DestSo`: could not parse alignment from '$($Match.Line)'"
            }
            $Align = [Convert]::ToUInt64($Matches[1], 16)
            if (($Align -lt 0x4000) -or (($Align % 0x4000) -ne 0)) {
                throw "16 KB ELF alignment check FAILED for $DestSo`: alignment 0x$($Align.ToString('x')) is not a non-zero multiple of 0x4000`n$($LoadLines -join "`n")"
            }
        }
        Write-Host "Verified 16 KB ELF LOAD alignment (>= 0x4000, multiple of 0x4000) for $Abi"
    }
}
} finally {
    Pop-Location
}

Write-Host "All Android native libraries built and verified."
