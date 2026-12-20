param(
    [string]$Version = "dev",
    [switch]$Package
)

$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")

Push-Location $repoRoot
try {
    $verNum = "0,0,0,0"
    if ($Version -match "^v?(\d+)\.(\d+)\.(\d+)") {
        $verNum = "$($Matches[1]),$($Matches[2]),$($Matches[3]),0"
    }

    Push-Location "cmd\sliceconnect"
    try {
        & windres -O coff -F pe-x86-64 "-DVER_NUM=$verNum" "-DVER_RAW=$Version" app.rc -o rsrc_windows_amd64.syso
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }

    $ldflags = "-H=windowsgui -X main.version=$Version"
    & go build -trimpath "-ldflags=$ldflags" -o sliceconnect.exe ./cmd/sliceconnect
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (-not $Package) {
        exit 0
    }

    foreach ($required in @("bin\libopenconnect-5.dll", "bin\wintun.dll")) {
        if (-not (Test-Path $required)) {
            throw "Missing runtime DLL: $required"
        }
    }

    $stage = "dist\stage"
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Force -Path "$stage\bin" | Out-Null
    Copy-Item "sliceconnect.exe", "LICENSE" -Destination $stage
    Copy-Item "bin\*.dll" -Destination "$stage\bin"
    foreach ($extra in @("bin\LICENSE.txt", "bin\RUNTIME-VERSIONS.txt")) {
        if (Test-Path $extra) {
            Copy-Item $extra -Destination "$stage\bin"
        }
    }
    if (Test-Path "bin\licenses") {
        Copy-Item "bin\licenses" -Destination "$stage\bin" -Recurse
    }

    $zip = "dist\sliceconnect-windows-amd64.zip"
    Compress-Archive -Path "$stage\*" -DestinationPath $zip -Force
    Remove-Item -Recurse -Force $stage

    $hash = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  sliceconnect-windows-amd64.zip" | Out-File -FilePath "$zip.sha256" -Encoding ascii -NoNewline
    Write-Host "Created $zip"
} finally {
    Pop-Location
}
