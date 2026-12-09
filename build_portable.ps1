<#
.SYNOPSIS
    一键编译 Kameleo Local Rust Edition，并可选同步/重新打包便携版与单文件版。

.EXAMPLE
    # 1. 仅编译 Release（产出 target\release\Kameleo.exe 与 kameleo-engine.exe）
    .\build_portable.ps1

.EXAMPLE
    # 2. 编译并自动替换已有便携目录内的 exe，同时重新生成 dist\Kameleo-Portable-Win64.zip 与 Kameleo-AllInOne.exe
    .\build_portable.ps1 -RuntimeDir "D:\Kameleo-Portable-Win64" -PackZip -PackAllInOne
#>
param(
    [string]$RuntimeDir = "",
    [switch]$PackZip,
    [switch]$PackAllInOne
)

$ErrorActionPreference = "Stop"
if (Test-Path "$env:USERPROFILE\.cargo\bin") {
    $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
}
Set-Location $PSScriptRoot

$cargoTomlRaw = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot "Cargo.toml"), [System.Text.UTF8Encoding]::new($false))
$verMatch = [regex]::Match($cargoTomlRaw, '(?ms)\[workspace\.package\].*?^\s*version\s*=\s*"([^"]+)"')
if (-not $verMatch.Success) {
    throw "无法从 Cargo.toml 解析 [workspace.package] version"
}
$workspaceVersion = $verMatch.Groups[1].Value.Trim()

function Sync-UsageReadme {
    param(
        [string]$SrcPath,
        [string]$DstPath,
        [string]$Version
    )
    if (-not (Test-Path -LiteralPath $SrcPath)) { return }
    $srcFull = (Resolve-Path -LiteralPath $SrcPath).ProviderPath
    $dstFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DstPath)
    $rawBytes = [System.IO.File]::ReadAllBytes($srcFull)
    $hasBom = ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF)
    $hasSingleBom = $hasBom -and -not ($rawBytes.Length -ge 6 -and $rawBytes[3] -eq 0xEF -and $rawBytes[4] -eq 0xBB -and $rawBytes[5] -eq 0xBF)
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $utf8Bom = [System.Text.UTF8Encoding]::new($true)
    $text = $utf8NoBom.GetString($rawBytes).TrimStart([char]0xFEFF)
    $primaryPat = '(?m)(Kameleo[^\r\n]*?离线便携版\s+)v\d+\.\d+\.\d+(?:[-+][^\s()]+)?'
    $fallbackPat = '(?m)^(\s*Kameleo[^\r\n]*?\s)v\d+\.\d+\.\d+(?:[-+][^\s()]+)?'
    if ([regex]::IsMatch($text, $primaryPat)) {
        $stamped = [regex]::Replace($text, $primaryPat, "`${1}v$Version")
    } else {
        # Use the instance Replace(input, replacement, count) overload (static Replace's 4th arg is RegexOptions!).
        $stamped = ([regex]$fallbackPat).Replace($text, "`${1}v$Version", 1)
    }
    $samePath = $srcFull.Equals($dstFull, [System.StringComparison]::OrdinalIgnoreCase)
    if (-not $samePath -or -not (Test-Path $dstFull) -or $stamped -ne $text -or -not $hasSingleBom) {
        [System.IO.File]::WriteAllText($dstFull, $stamped, $utf8Bom)
    }
}

Write-Host "=== [1/3] 编译纯 Rust Release 工作区 v$workspaceVersion（静态 CRT，零 VCRUNTIME140.dll 依赖）===" -ForegroundColor Cyan
cargo build --release --workspace
if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release --workspace 失败（退出码：$LASTEXITCODE）"
}

New-Item -ItemType Directory -Force -Path "dist" | Out-Null
Copy-Item "target\release\Kameleo.exe" "dist\Kameleo.exe" -Force
Copy-Item "target\release\kameleo-engine.exe" "dist\kameleo-engine.exe" -Force
Write-Host "[OK] 已生成 dist\Kameleo.exe 与 dist\kameleo-engine.exe" -ForegroundColor Green

if (-not $RuntimeDir) {
    Write-Host "`n提示：如需更新已有便携包或重打 ZIP/单文件版，请传入 -RuntimeDir 指向含 c.db 和 kernels 的便携目录。" -ForegroundColor Yellow
    Write-Host "示例：.\build_portable.ps1 -RuntimeDir `"C:\path\to\Kameleo-Portable-Win64`" -PackZip -PackAllInOne" -ForegroundColor Yellow
    exit 0
}

$cdbPath = Join-Path $RuntimeDir "c.db"
$kernelsRoot = Join-Path $RuntimeDir "kernels"
if (-not (Test-Path $cdbPath)) { throw "未在 $RuntimeDir 找到 c.db" }
if (-not (Test-Path $kernelsRoot)) { throw "未在 $RuntimeDir 找到 kernels 目录" }

function Get-KernelSortKey {
    param([System.IO.DirectoryInfo]$Dir)
    $ver = $null
    $browserDir = Join-Path $Dir.FullName "browser"
    $isJunglefox = $Dir.Name -like "junglefox-*"
    if ($isJunglefox) {
        foreach ($appIni in @((Join-Path $browserDir "application.ini"), (Join-Path $Dir.FullName "application.ini"))) {
            if (Test-Path $appIni) {
                $m = Select-String -Path $appIni -Pattern '^\s*Version\s*=\s*(.+)$' | Select-Object -First 1
                if ($m) {
                    $ver = $m.Matches[0].Groups[1].Value.Trim()
                    break
                }
            }
        }
    }
    if (-not $ver -and (Test-Path $browserDir)) {
        $manifest = Get-ChildItem $browserDir -Filter "*.manifest" -File -ErrorAction SilentlyContinue |
            Where-Object { [System.IO.Path]::GetFileNameWithoutExtension($_.Name) -match '^[1-9]\d*(?:\.\d+)*$' } |
            Sort-Object {
                $p = @([System.IO.Path]::GetFileNameWithoutExtension($_.Name) -split '\.' | ForEach-Object { [int]$_ })
                while ($p.Count -lt 4) { $p += 0 }
                "{0:D6}.{1:D6}.{2:D6}.{3:D6}" -f $p[0], $p[1], $p[2], $p[3]
            } -Descending |
            Select-Object -First 1
        if ($manifest) {
            $ver = [System.IO.Path]::GetFileNameWithoutExtension($manifest.Name)
        }
    }
    if (-not $ver -and -not $isJunglefox) {
        foreach ($appIni in @((Join-Path $browserDir "application.ini"), (Join-Path $Dir.FullName "application.ini"))) {
            if (Test-Path $appIni) {
                $m = Select-String -Path $appIni -Pattern '^\s*Version\s*=\s*(.+)$' | Select-Object -First 1
                if ($m) {
                    $ver = $m.Matches[0].Groups[1].Value.Trim()
                    break
                }
            }
        }
    }
    if (-not $ver -and $Dir.Name -match '(?:chroma|junglefox)-([0-9]+(?:\.[0-9]+)*)') {
        $ver = $Matches[1]
    }
    $parts = @()
    if ($ver) {
        foreach ($tok in ($ver -split '[^0-9]+')) {
            if ($tok -match '^\d+$') { $parts += [int]$tok }
        }
    }
    while ($parts.Count -lt 4) { $parts += 0 }
    return ("{0:D6}.{1:D6}.{2:D6}.{3:D6}|{4}" -f $parts[0], $parts[1], $parts[2], $parts[3], $Dir.Name)
}

$kernelDir = Get-ChildItem $kernelsRoot -Directory |
    Where-Object { $_.Name -like "chroma-*" } |
    Sort-Object { Get-KernelSortKey $_ } -Descending |
    Select-Object -First 1
if (-not $kernelDir) { throw "未在 $kernelsRoot 找到 chroma-* 内核目录" }

$junglefoxDir = Get-ChildItem $kernelsRoot -Directory |
    Where-Object { $_.Name -like "junglefox-*" } |
    Sort-Object { Get-KernelSortKey $_ } -Descending |
    Select-Object -First 1

Write-Host "`n=== [2/3] 组装干净便携目录 dist\Kameleo-Portable-Win64 ===" -ForegroundColor Cyan
$stage = "dist\Kameleo-Portable-Win64"
$runtimeResolved = (Resolve-Path $RuntimeDir).Path.TrimEnd('\', '/')
$stageFull = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $stage)).TrimEnd('\', '/')
$inPlace = $runtimeResolved.Equals($stageFull, [System.StringComparison]::OrdinalIgnoreCase)
if (-not $inPlace -and $runtimeResolved.StartsWith("$stageFull\", [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "-RuntimeDir ($runtimeResolved) 位于暂存目录 $stageFull 内部，已阻止清空以保护运行资源！"
}

$sdkSrc = Join-Path $PSScriptRoot "sdk\python\kameleo_stealth.py"
if (-not (Test-Path -LiteralPath $sdkSrc)) { throw "未找到 Python 隐身 SDK: $sdkSrc" }

if ($inPlace) {
    Write-Host "[INFO] -RuntimeDir 与输出目录相同，原地刷新二进制（保留 c.db / kernels / data）" -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path "$stage\data", "$stage\kernels", "$stage\sdk" | Out-Null
    Copy-Item "target\release\Kameleo.exe" "$stage\Kameleo.exe" -Force
    Copy-Item "target\release\kameleo-engine.exe" "$stage\kameleo-engine.exe" -Force
    Copy-Item -LiteralPath $sdkSrc -Destination "$stage\sdk\kameleo_stealth.py" -Force
    Set-Content -Path "$stage\data\.portable" -Value "Kameleo Local Rust Edition - Portable Data Directory" -Encoding UTF8
    $readmeInPlace = Join-Path $stage "使用说明.txt"
    if (Test-Path $readmeInPlace) {
        Sync-UsageReadme -SrcPath $readmeInPlace -DstPath $readmeInPlace -Version $workspaceVersion
    }
} else {
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Force -Path "$stage\data", "$stage\kernels", "$stage\sdk" | Out-Null

    Copy-Item "target\release\Kameleo.exe" "$stage\Kameleo.exe" -Force
    Copy-Item "target\release\kameleo-engine.exe" "$stage\kameleo-engine.exe" -Force
    Copy-Item -LiteralPath $sdkSrc -Destination "$stage\sdk\kameleo_stealth.py" -Force
    Copy-Item $cdbPath "$stage\c.db" -Force
    Copy-Item $kernelDir.FullName "$stage\kernels\$($kernelDir.Name)" -Recurse -Force
    if ($junglefoxDir) {
        Write-Host "[INFO] 同时打包 Junglefox 内核：$($junglefoxDir.Name)" -ForegroundColor Cyan
        Copy-Item $junglefoxDir.FullName "$stage\kernels\$($junglefoxDir.Name)" -Recurse -Force
    }
    Set-Content -Path "$stage\data\.portable" -Value "Kameleo Local Rust Edition - Portable Data Directory" -Encoding UTF8

    $readmeSrc = Join-Path $RuntimeDir "使用说明.txt"
    Sync-UsageReadme -SrcPath $readmeSrc -DstPath (Join-Path $stage "使用说明.txt") -Version $workspaceVersion
}

if ($PackAllInOne) {
    Write-Host "`n=== [3a] 打包单文件内嵌版 dist\Kameleo-AllInOne.exe ===" -ForegroundColor Cyan
    $packArgs = @("--pack-bundle", "target\release\Kameleo.exe", "dist\Kameleo-AllInOne.exe", $cdbPath, $kernelDir.FullName, "6")
    if ($junglefoxDir) {
        Write-Host "[INFO] 单文件版同时内嵌 Junglefox 内核：$($junglefoxDir.Name)" -ForegroundColor Cyan
        $packArgs += $junglefoxDir.FullName
    }
    & "target\release\kameleo-engine.exe" @packArgs
    if ($LASTEXITCODE -ne 0) {
        throw "kameleo-engine.exe --pack-bundle 失败（退出码：$LASTEXITCODE）"
    }
}

if ($PackZip) {
    Write-Host "`n=== [3b] 打包标准 Windows 兼容便携压缩包 dist\Kameleo-Portable-Win64.zip ===" -ForegroundColor Cyan
    $zipOut = Join-Path (Resolve-Path "dist").Path "Kameleo-Portable-Win64.zip"
    if (Test-Path $zipOut) { Remove-Item $zipOut -Force }
    if ($inPlace) {
        # In-place mode keeps operator's live private `data/` in `$stage\data`; build a clean
        # temporary staging copy WITHOUT private `data/` so secrets/profiles NEVER leak into the release ZIP!
        $cleanZipRoot = Join-Path (Resolve-Path "dist").Path "_clean_zip_stage"
        $cleanZipDir = Join-Path $cleanZipRoot "Kameleo-Portable-Win64"
        try {
            if (Test-Path $cleanZipRoot) { Remove-Item -Recurse -Force $cleanZipRoot }
            New-Item -ItemType Directory -Force -Path "$cleanZipDir\data", "$cleanZipDir\kernels", "$cleanZipDir\sdk" | Out-Null
            Copy-Item "target\release\Kameleo.exe" "$cleanZipDir\Kameleo.exe" -Force
            Copy-Item "target\release\kameleo-engine.exe" "$cleanZipDir\kameleo-engine.exe" -Force
            Copy-Item -LiteralPath $sdkSrc -Destination "$cleanZipDir\sdk\kameleo_stealth.py" -Force
            Copy-Item $cdbPath "$cleanZipDir\c.db" -Force
            Copy-Item $kernelDir.FullName "$cleanZipDir\kernels\$($kernelDir.Name)" -Recurse -Force
            if ($junglefoxDir) {
                Copy-Item $junglefoxDir.FullName "$cleanZipDir\kernels\$($junglefoxDir.Name)" -Recurse -Force
            }
            Set-Content -Path "$cleanZipDir\data\.portable" -Value "Kameleo Local Rust Edition - Portable Data Directory" -Encoding UTF8
            $readmeSrc = Join-Path $RuntimeDir "使用说明.txt"
            Sync-UsageReadme -SrcPath $readmeSrc -DstPath (Join-Path $cleanZipDir "使用说明.txt") -Version $workspaceVersion
            Compress-Archive -Path $cleanZipDir -DestinationPath $zipOut -CompressionLevel Optimal
        } finally {
            if (Test-Path $cleanZipRoot) { Remove-Item -Recurse -Force $cleanZipRoot }
        }
    } else {
        Compress-Archive -Path $stage -DestinationPath $zipOut -CompressionLevel Optimal
    }
    Write-Host "[OK] 已生成 $zipOut" -ForegroundColor Green
}

Write-Host "`n全部完成！" -ForegroundColor Green
