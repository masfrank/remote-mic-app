<#
.SYNOPSIS
  校验 SayAll Bridge 固件产物的身份（SHA-256 / 大小 / 时间 / 路径），禁止自比较与默认通过。

.DESCRIPTION
  六种模式。所有模式都不再为产物路径提供默认值：必须显式传入 -ArtifactPath
  （或兼容的 -FirmwarePath），避免把磁盘上遗留的旧 G1 产物误当成新构建。

  -Mode baseline
      只校验 G1 交付产物（必须显式 -ArtifactOrigin delivery）：
        SHA-256 = e4d5ff60c5215e8658eeb543a3d89a1fbb19ac6860758d8a4db257cb1d425f42
        大小    = 1396192 bytes
      基线文件 scripts/bridge-firmware-baseline.json 与脚本常量必须一致。
      SHA/大小不一致输出 FAIL；缺失/不可读/采样不稳定输出 INCONCLUSIVE。
      即使 SHA 匹配，缺少 -ProvenancePath 指向的外部交付证明也只能输出
      INCONCLUSIVE，不能把本地锚点当作 G1 交付证据。
      -ExpectedSha / -ExpectedShaOverride 不允许用于本模式。

  -Mode build-equivalence
      校验新构建与 G1 的内容等价性：要求 -ArtifactPath、显式 -BuildExitCode=0；
      把 G25-FW-10 记录的 64 字节 ELF app-SHA/镜像校验和区域清零后比较
      normalizedSha256（见基线 JSON normalizedMaskRanges）。完整 SHA 可以不同，
      但掩码外字节必须完全一致。外部 -ProvenancePath 未验证时只输出
      content_matches=true + INCONCLUSIVE，不输出 PASS。

  -Mode snapshot
      把 -ArtifactPath 指向的产物复制成只读快照，并把快照的完整路径、大小、
      修改时间、SHA-256（含独立 .NET 实现复核值）、采样时间写入
      artifacts/research/firmware-identity.json。
      默认快照路径：artifacts/research/firmware-snapshots/firmware-<mtime>-<sha12>.bin
      可用 -SnapshotPath 指定。快照已存在且身份相同则复用；身份不同则拒绝覆盖
      （INCONCLUSIVE）。复制前后会重新采样源产物；任何不一致都按 INCONCLUSIVE 处理。

  -Mode record
      校验并记录一次新构建。必须显式传入 -ArtifactPath、-BuildExitCode、
      -BuildCommand、-BuildStartedAtUtc；拒绝 G1 交付产物路径（记录构建产物，
      交付产物用 -Mode snapshot）。构建失败：exit 1，绝不写入记录；产物 mtime
      早于构建开始、或构建开始超过 720 分钟，按 stale/INCONCLUSIVE 处理且不写记录。
      成功时记录父仓库 HEAD、固件上游克隆 HEAD/工作树状态、构建命令/开始时间/
      退出码、产物路径、完整 SHA + 独立 SHA、归一化内容 SHA、大小、时间，
      以及外部 provenance。publishAllowed 需要内容匹配、产物新鲜、上游 HEAD
      有效、外部 provenance 已验证四项同时成立；否则仍写审计记录但
      publishAllowed=false、exit 1。

  -Mode verify
      对任意文件验签：
        -ArtifactPath <file> -ExpectedSha <64-hex>
      -ExpectedSha 必须来自外部输入；缺失或非法直接 INCONCLUSIVE，绝不使用
      同一文件的实际 SHA 反填。SHA 匹配输出 PASS/exit 0，不匹配输出 FAIL/exit 1。

  -Mode audit
      读取 artifacts/research/firmware-identity.json，重新采样产物并校验
      记录 schema、路径/时间/大小/SHA（含独立 SHA、归一化 SHA）、build 字段、
      固件上游 HEAD、provenance 与 publishAllowed 的一致性。
      legacy/invalidated 记录输出 INVALIDATED/exit 1；不完整记录 INCONCLUSIVE。

  一致性红线：路径、时间、大小、哈希任一项与实际文件或记录内部自相矛盾时，
  一律输出 INCONCLUSIVE 且 exit 1。

.PARAMETER Mode
  baseline（默认）、build-equivalence、snapshot、record、verify 或 audit。

.PARAMETER ArtifactOrigin
  baseline 必须显式传 delivery（G1 交付产物）；build-equivalence/record 只接受
  build 或不传。用于防止“默认路径 + 未声明来源”静默校验旧产物。

.PARAMETER BuildExitCode
  构建进程的真实退出码；record 和 build-equivalence 必须显式传入。
  baseline 若显式传入非 0 值，同样拒绝验证/发布旧产物。

.PARAMETER BuildStartedAtUtc
  record 必填；本次构建开始的 ISO-8601 UTC 时间，用于拒绝 mtime 早于构建
  开始的 stale 产物，并限制构建开始时间不超过 720 分钟前。

.PARAMETER BuildCommand
  实际执行的构建命令；record 模式构建成功时必须显式传入并原样记录。

.PARAMETER ArtifactPath
  产物路径；相对路径按仓库根目录解析。所有模式都必须显式传入（audit 可选，
  用于交叉核对记录中的路径）。

.PARAMETER ExpectedSha
  外部提供的期望 SHA-256（64 位十六进制）；仅 verify 模式使用。

.PARAMETER ExpectedShaOverride
  兼容旧调用的 verify 模式期望 SHA 别名；baseline 模式禁止使用。

.PARAMETER FirmwarePath
  ArtifactPath 的兼容别名。两者同时传入但指向不同文件时按路径矛盾处理。

.PARAMETER SnapshotPath
  snapshot 模式的快照目标路径；相对路径按仓库根目录解析。

.PARAMETER BaselinePath
  G1 本地锚点记录（JSON）；默认 scripts/bridge-firmware-baseline.json。

.PARAMETER ProvenancePath
  仓库之外的外部交付证明 JSON；baseline/build-equivalence 输出 PASS 以及
  record 的 publishAllowed=true 都要求它通过校验。脚本只校验字段一致性与
  外部性，不内置签名信任根。

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-bridge-firmware.ps1 -Mode baseline -ArtifactOrigin delivery -ArtifactPath artifacts\firmware\sayall-bridge\firmware.bin -ProvenancePath D:\delivery\g1-provenance.json

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-bridge-firmware.ps1 -Mode build-equivalence -ArtifactPath firmware\sayall-bridge\.pio\build\esp32s3_n16r8\firmware.bin -BuildExitCode 0 -ProvenancePath D:\delivery\g1-provenance.json

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-bridge-firmware.ps1 -Mode snapshot -ArtifactPath artifacts\firmware\sayall-bridge\firmware.bin

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-bridge-firmware.ps1 -Mode record -ArtifactPath firmware\sayall-bridge\.pio\build\esp32s3_n16r8\firmware.bin -BuildExitCode 0 -BuildCommand "pio run -e esp32s3_n16r8" -BuildStartedAtUtc 2026-11-09T10:00:00Z -ProvenancePath D:\delivery\g1-provenance.json

.EXAMPLE
  # 外部期望值：不得由本次实际 SHA 反填
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-bridge-firmware.ps1 -Mode verify -ArtifactPath artifacts\firmware\sayall-bridge\firmware.bin -ExpectedSha e4d5ff60c5215e8658eeb543a3d89a1fbb19ac6860758d8a4db257cb1d425f42

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-bridge-firmware.ps1 -Mode audit
#>
[CmdletBinding()]
param(
    [ValidateSet('baseline', 'snapshot', 'record', 'verify', 'audit', 'build-equivalence')]
    [string]$Mode = 'baseline',

    [ValidateSet('delivery', 'build')]
    [string]$ArtifactOrigin = '',

    [int]$BuildExitCode = 0,

    [string]$BuildStartedAtUtc = '',

    [Alias('BuildCommandLine')]
    [string]$BuildCommand = '',

    [string]$ArtifactPath = '',

    [string]$ExpectedSha = '',

    [string]$ExpectedShaOverride = '',

    [string]$FirmwarePath = '',

    [string]$SnapshotPath = '',

    [string]$BaselinePath = '',

    [string]$ProvenancePath = ''
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

# ---------------------------------------------------------------------------
# 固定基线：只能来自 G1 交付事实，不能由本次运行的实际 SHA 填充。
# normalizedSha256 把 ELF app-SHA 与镜像校验和所在 64 字节区域清零后计算，
# 仅用于判断新构建与 G1 的内容是否一致（G25-FW-10），不能替代完整交付 SHA。
# ---------------------------------------------------------------------------
$BaselineSha = 'e4d5ff60c5215e8658eeb543a3d89a1fbb19ac6860758d8a4db257cb1d425f42'
$BaselineSizeBytes = [int64]1396192
$BaselineNormalizedSha = '0f3673e5485af28e08b2a56d057bcbbb8f0e1f468e6534bfd2738743827714b0'
$BaselineMaskRanges = @(
    [pscustomobject]@{ Start = 176; End = 196 },
    [pscustomobject]@{ Start = 198; End = 207 },
    [pscustomobject]@{ Start = 1396159; End = 1396191 }
)
$BaselineMaskRangesJson = @(
    [ordered]@{ start = 176; end = 196 },
    [ordered]@{ start = 198; end = 207 },
    [ordered]@{ start = 1396159; end = 1396191 }
)
$MaxBuildAgeMinutes = 720

$RepoRoot = Split-Path -Parent $PSScriptRoot
$IdentityPath = Join-Path (Join-Path $RepoRoot 'artifacts\research') 'firmware-identity.json'
$G1DeliveryPath = Join-Path $RepoRoot 'artifacts\firmware\sayall-bridge\firmware.bin'
$DocumentedBuildOutputPath = Join-Path $RepoRoot 'firmware\sayall-bridge\.pio\build\esp32s3_n16r8\firmware.bin'
$DefaultSnapshotDirectory = Join-Path (Join-Path $RepoRoot 'artifacts\research') 'firmware-snapshots'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Verdict([string]$Value) {
    Write-Host ('verdict:              ' + $Value)
}

function Fail([string]$Message) {
    if (-not [string]::IsNullOrWhiteSpace($Message)) {
        Write-Host ('ERROR: ' + $Message) -ForegroundColor Red
    }
    Write-Verdict 'FAIL'
    exit 1
}

function Inconclusive([string]$Message) {
    if (-not [string]::IsNullOrWhiteSpace($Message)) {
        Write-Host ('INCONCLUSIVE: ' + $Message) -ForegroundColor Yellow
    }
    Write-Verdict 'INCONCLUSIVE'
    exit 1
}

function Get-RepoRelativePath([string]$FullPath) {
    $root = $RepoRoot.TrimEnd([char[]]('\', '/'))
    $prefix = $root + [System.IO.Path]::DirectorySeparatorChar
    if ($FullPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $FullPath.Substring($prefix.Length).Replace('\', '/')
    }
    return $FullPath
}

function Resolve-RepoPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return ''
    }
    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $RepoRoot $Path))
}

function Test-SamePath([string]$Left, [string]$Right) {
    if ([string]::IsNullOrWhiteSpace($Left) -or [string]::IsNullOrWhiteSpace($Right)) {
        return $false
    }
    $leftFull = [System.IO.Path]::GetFullPath($Left).TrimEnd([char[]]('\', '/'))
    $rightFull = [System.IO.Path]::GetFullPath($Right).TrimEnd([char[]]('\', '/'))
    return [string]::Equals($leftFull, $rightFull, [System.StringComparison]::OrdinalIgnoreCase)
}

# ConvertFrom-Json 在 PowerShell 7 会把 ISO 时间字符串自动转成 DateTime，
# 在 Windows PowerShell 5.1 则保留字符串；统一归一化后再比较。
function ConvertTo-IsoUtcText($Value) {
    if ($Value -is [DateTime]) {
        return ([DateTime]$Value).ToUniversalTime().ToString('o')
    }
    if ($Value -is [DateTimeOffset]) {
        return ([DateTimeOffset]$Value).UtcDateTime.ToString('o')
    }
    return [string]$Value
}

function ConvertFrom-IsoUtc($Text, [string]$Label) {
    if ($Text -is [DateTime]) {
        return ([DateTime]$Text).ToUniversalTime()
    }
    if ($Text -is [DateTimeOffset]) {
        return ([DateTimeOffset]$Text).UtcDateTime
    }
    $textValue = [string]$Text
    $parsed = [DateTime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::RoundtripKind
    if (-not [DateTime]::TryParse($textValue, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        Inconclusive ($Label + ' is not a valid ISO-8601 timestamp: ' + $textValue)
    }
    return $parsed.ToUniversalTime()
}

# 采样文件身份。前后两次 stat + 两次哈希，任何变化都视为 INCONCLUSIVE，
# 避免把“采样期间被改写”的文件记录成一个确定身份。
function Get-Sha256DotNet([string]$Path) {
    $stream = [System.IO.File]::Open(
        $Path,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            return ([System.BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function Get-ArtifactRole([string]$Path) {
    if (Test-SamePath $Path $G1DeliveryPath) {
        return 'g1-delivery'
    }
    $g1Directory = (Split-Path -Parent $G1DeliveryPath).TrimEnd([char[]]('\', '/'))
    $g1Prefix = $g1Directory + [System.IO.Path]::DirectorySeparatorChar
    if ($Path.StartsWith($g1Prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return 'g1-delivery-tree'
    }
    if (Test-SamePath $Path $DocumentedBuildOutputPath) {
        return 'documented-build-output'
    }
    return 'external-build-output'
}

# 归一化内容哈希：只把 ELF app-SHA 与镜像校验和所在的 64 字节清零，
# 其余字节必须与 G1 完全一致。用于校验新构建，不能替代完整交付 SHA。
function Get-NormalizedFirmwareIdentity([string]$Path, [string]$Label) {
    $artifact = Get-StableFileIdentity $Path $Label
    if ($artifact.SizeBytes -ne $BaselineSizeBytes) {
        return [pscustomobject]@{
            Artifact          = $artifact
            SizeMatches       = $false
            NormalizedSha256  = ''
            MaskRanges        = $BaselineMaskRanges
        }
    }

    $bytes = [System.IO.File]::ReadAllBytes($artifact.Path)
    if ([int64]$bytes.Length -ne $artifact.SizeBytes) {
        Inconclusive ($Label + ' size changed while reading for the normalized hash')
    }
    foreach ($range in $BaselineMaskRanges) {
        if ($range.Start -lt 0 -or $range.End -lt $range.Start -or $range.End -ge $bytes.Length) {
            Inconclusive ('normalized content mask is out of bounds: ' + $range.Start + '-' + $range.End)
        }
        for ($index = $range.Start; $index -le $range.End; $index++) {
            $bytes[$index] = 0
        }
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $normalized = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }

    $after = Get-StableFileIdentity $artifact.Path ($Label + ' after normalized hash')
    if ($after.SizeBytes -ne $artifact.SizeBytes -or
        $after.Sha256 -ne $artifact.Sha256 -or
        $after.LastWriteUtc -ne $artifact.LastWriteUtc) {
        Inconclusive ($Label + ' changed while computing the normalized hash')
    }

    [pscustomobject]@{
        Artifact         = $artifact
        SizeMatches      = $true
        NormalizedSha256 = $normalized
        MaskRanges       = $BaselineMaskRanges
    }
}

# 外部来源证明是独立输入：必须位于仓库之外，且不能引用本仓库内的产物/报告。
# 本函数只校验清单一致性与来源字段，不内置信任根；签名/发布系统的验证由外部完成。
function Get-ExternalProvenance([string]$Path) {
    $result = [ordered]@{
        Verified        = $false
        Reason          = ''
        Path            = ''
        PathRelative    = ''
        SourceType      = ''
        SourceReference = ''
        Method          = ''
        VerifiedBy      = ''
        VerifiedAtUtc   = ''
    }

    if ([string]::IsNullOrWhiteSpace($Path)) {
        $result.Reason = '-ProvenancePath not provided; local baseline anchors are not external G1 delivery proof.'
        return [pscustomobject]$result
    }

    $full = Resolve-RepoPath $Path
    $result.Path = $full
    $result.PathRelative = Get-RepoRelativePath $full
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        $result.Reason = 'provenance attestation is missing: ' + $full
        return [pscustomobject]$result
    }
    $rootPrefix = $RepoRoot.TrimEnd([char[]]('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
    if ($full.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $result.Reason = 'provenance attestation is inside the repository; it is not independent: ' + $full
        return [pscustomobject]$result
    }

    try {
        $o = Get-Content -LiteralPath $full -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        $result.Reason = 'cannot parse provenance attestation: ' + $_.Exception.Message
        return [pscustomobject]$result
    }
    if ($null -eq $o.source -or $null -eq $o.verification) {
        $result.Reason = 'provenance attestation requires source and verification objects'
        return [pscustomobject]$result
    }

    $sha = [string]$o.artifactSha256
    if ($sha -notmatch '^[0-9a-fA-F]{64}$') {
        $result.Reason = 'provenance artifactSha256 is missing or invalid: ' + $sha
        return [pscustomobject]$result
    }
    $sha = $sha.ToLowerInvariant()
    if ($sha -ne $BaselineSha) {
        $result.Reason = 'provenance artifactSha256 disagrees with the fixed baseline: ' + $sha
        return [pscustomobject]$result
    }
    if ($null -eq $o.artifactSizeBytes -or [int64]$o.artifactSizeBytes -ne $BaselineSizeBytes) {
        $result.Reason = 'provenance artifactSizeBytes disagrees with the fixed baseline'
        return [pscustomobject]$result
    }

    $sourceType = [string]$o.source.type
    if ($sourceType -notin @('release-asset', 'signed-manifest', 'delivery-receipt', 'upstream-release')) {
        $result.Reason = 'provenance source.type is not an accepted external source: ' + $sourceType
        return [pscustomobject]$result
    }
    $reference = [string]$o.source.reference
    if ([string]::IsNullOrWhiteSpace($reference)) {
        $result.Reason = 'provenance source.reference is missing'
        return [pscustomobject]$result
    }
    if ($reference -match '^(?i)(artifacts[\\/]|firmware[\\/]|scripts[\\/]|[A-Za-z]:[\\/]|\\\\|/mnt/)') {
        $result.Reason = 'provenance source.reference points inside the local workspace: ' + $reference
        return [pscustomobject]$result
    }

    if ($o.verification.verified -ne $true) {
        $result.Reason = 'provenance verification.verified is not true'
        return [pscustomobject]$result
    }
    $method = [string]$o.verification.method
    $verifiedBy = [string]$o.verification.verifiedBy
    $verifiedAt = [string]$o.verification.verifiedAtUtc
    if ([string]::IsNullOrWhiteSpace($method) -or [string]::IsNullOrWhiteSpace($verifiedBy)) {
        $result.Reason = 'provenance verification.method and verifiedBy are required'
        return [pscustomobject]$result
    }
    $parsedAt = [DateTime]::MinValue
    if (-not [DateTime]::TryParse($verifiedAt, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsedAt)) {
        $result.Reason = 'provenance verification.verifiedAtUtc is not a valid ISO-8601 timestamp: ' + $verifiedAt
        return [pscustomobject]$result
    }

    $result.Verified = $true
    $result.SourceType = $sourceType
    $result.SourceReference = $reference
    $result.Method = $method
    $result.VerifiedBy = $verifiedBy
    $result.VerifiedAtUtc = $verifiedAt
    return [pscustomobject]$result
}

# 源码身份：父仓库 HEAD + 固件上游克隆 HEAD/工作树状态。父仓库 HEAD 不能
# 替代固件上游 commit；Record 的 publishAllowed 需要 upstreamVerified=true。
function Get-FirmwareSourceIdentity {
    $result = [ordered]@{
        RepoHead              = ''
        RepoHeadVerified      = $false
        FirmwareUpstreamHead  = ''
        FirmwareUpstreamPath  = ''
        FirmwareWorktreeDirty = $null
        UpstreamVerified      = $false
        Reason                = ''
    }

    try {
        $repoHead = [string](& git -C $RepoRoot rev-parse HEAD 2>$null)
        if ($LASTEXITCODE -eq 0) {
            $repoHead = $repoHead.Trim().ToLowerInvariant()
            if ($repoHead -match '^[0-9a-f]{40}([0-9a-f]{24})?$') {
                $result.RepoHead = $repoHead
                $result.RepoHeadVerified = $true
            }
        }
    } catch {
        $result.RepoHeadVerified = $false
    }

    $upstreamPath = Join-Path (Join-Path $RepoRoot 'artifacts\firmware') 'sayall-bridge'
    if (Test-Path -LiteralPath (Join-Path $upstreamPath '.git')) {
        $result.FirmwareUpstreamPath = Get-RepoRelativePath $upstreamPath
        try {
            $upstreamHead = [string](& git -C $upstreamPath rev-parse HEAD 2>$null)
            if ($LASTEXITCODE -eq 0) {
                $upstreamHead = $upstreamHead.Trim().ToLowerInvariant()
                if ($upstreamHead -match '^[0-9a-f]{40}([0-9a-f]{24})?$') {
                    $result.FirmwareUpstreamHead = $upstreamHead
                    $result.UpstreamVerified = $true
                }
            }
            $statusLines = @(& git -C $upstreamPath status --porcelain 2>$null)
            if ($LASTEXITCODE -eq 0) {
                $result.FirmwareWorktreeDirty = ($statusLines.Count -gt 0)
            }
        } catch {
            $result.UpstreamVerified = $false
        }
    }

    if (-not $result.UpstreamVerified) {
        $result.Reason = 'firmware upstream clone HEAD is unavailable at ' + $upstreamPath
    }
    return [pscustomobject]$result
}

function Get-StableFileIdentity([string]$Path, [string]$Label) {
    $full = Resolve-RepoPath $Path
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        Inconclusive ($Label + ' is missing or not a regular file: ' + $full)
    }

    $before = Get-Item -LiteralPath $full -Force
    if (($before.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Inconclusive ($Label + ' is a reparse point; path identity is ambiguous: ' + $full)
    }

    $sizeBefore = [int64]$before.Length
    $mtimeBefore = $before.LastWriteTimeUtc
    $shaFirst = ''
    $shaSecond = ''
    $shaIndependent = ''
    $shaIndependentSecond = ''
    try {
        $shaFirst = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
        $shaIndependent = Get-Sha256DotNet $full
        $after = Get-Item -LiteralPath $full -Force
        $shaSecond = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
        $shaIndependentSecond = Get-Sha256DotNet $full
        $afterSecond = Get-Item -LiteralPath $full -Force
    } catch {
        Inconclusive ('cannot read or hash ' + $Label + ': ' + $_.Exception.Message)
    }

    if ($shaIndependent -ne $shaFirst -or $shaIndependentSecond -ne $shaSecond) {
        Inconclusive ($Label + ' Get-FileHash and System.Security.Cryptography.SHA256 disagree: ' + $full)
    }
    if ([int64]$after.Length -ne $sizeBefore -or $after.LastWriteTimeUtc -ne $mtimeBefore -or
        [int64]$afterSecond.Length -ne $sizeBefore -or $afterSecond.LastWriteTimeUtc -ne $mtimeBefore -or
        $shaSecond -ne $shaFirst) {
        Inconclusive ($Label + ' changed while being sampled (size, mtime, or sha256 is not stable): ' + $full)
    }

    $sampledAt = (Get-Date).ToUniversalTime()
    if ($mtimeBefore -gt $sampledAt.AddMinutes(5)) {
        Inconclusive ($Label + ' lastWriteUtc is in the future relative to the sample time: ' + $mtimeBefore.ToString('o'))
    }

    [pscustomobject]@{
        Path         = $full
        PathRelative = Get-RepoRelativePath $full
        SizeBytes    = $sizeBefore
        Sha256       = $shaFirst
        Sha256Independent = $shaIndependent
        Sha256Method = 'Get-FileHash+System.Security.Cryptography.SHA256'
        LastWriteUtc = $mtimeBefore.ToString('o')
        SampledAtUtc = $sampledAt.ToString('o')
        ReadOnly     = [bool]($afterSecond.Attributes -band [System.IO.FileAttributes]::ReadOnly)
    }
}

# 固定基线双锚点：脚本常量 + 独立基线记录文件；两者必须一致。
# 期望值只来自这两个外部输入，绝不由本次实际 SHA 反填。
function Get-FixedBaseline([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) {
        $Path = Join-Path $RepoRoot 'scripts\bridge-firmware-baseline.json'
    } else {
        $Path = Resolve-RepoPath $Path
    }
    $Path = [System.IO.Path]::GetFullPath($Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Inconclusive ('baseline record is missing: ' + $Path + '; refusing to self-compare.')
    }
    try {
        $record = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Inconclusive ('cannot parse baseline record: ' + $_.Exception.Message)
    }

    $fileSha = [string]$record.sha256
    if ($fileSha -notmatch '^[0-9a-fA-F]{64}$') {
        Inconclusive ('baseline record sha256 is invalid: ' + $fileSha)
    }
    if ($null -eq $record.sizeBytes) {
        Inconclusive 'baseline record sizeBytes is missing'
    }
    $fileSize = [int64]$record.sizeBytes
    if ($fileSize -le 0) {
        Inconclusive ('baseline record sizeBytes is invalid: ' + $fileSize)
    }
    $fileSha = $fileSha.ToLowerInvariant()
    if ($fileSha -ne $BaselineSha -or $fileSize -ne $BaselineSizeBytes) {
        Inconclusive ('baseline record disagrees with the fixed G1 anchor: file=' + $fileSha + '/' + $fileSize + ' anchor=' + $BaselineSha + '/' + $BaselineSizeBytes)
    }

    $fileNormalized = [string]$record.normalizedSha256
    if (-not [string]::IsNullOrWhiteSpace($fileNormalized)) {
        if ($fileNormalized -notmatch '^[0-9a-fA-F]{64}$') {
            Inconclusive ('baseline record normalizedSha256 is invalid: ' + $fileNormalized)
        }
        $fileNormalized = $fileNormalized.ToLowerInvariant()
        if ($fileNormalized -ne $BaselineNormalizedSha) {
            Inconclusive ('baseline record normalizedSha256 disagrees with the fixed content anchor: file=' + $fileNormalized + ' anchor=' + $BaselineNormalizedSha)
        }
    } else {
        $fileNormalized = $BaselineNormalizedSha
    }
    if ($null -ne $record.normalizedMaskRanges) {
        if (@($record.normalizedMaskRanges).Count -ne $BaselineMaskRanges.Count) {
            Inconclusive 'baseline record normalizedMaskRanges has the wrong count'
        }
        for ($index = 0; $index -lt $BaselineMaskRanges.Count; $index++) {
            $expectedRange = $BaselineMaskRanges[$index]
            $actualRange = @($record.normalizedMaskRanges)[$index]
            if ($null -eq $actualRange.start -or $null -eq $actualRange.end -or
                [int]$actualRange.start -ne $expectedRange.Start -or
                [int]$actualRange.end -ne $expectedRange.End) {
                Inconclusive ('baseline record normalizedMaskRanges[' + $index + '] disagrees with the fixed content anchor')
            }
        }
    }

    [pscustomobject]@{
        Sha256             = $BaselineSha
        SizeBytes          = $BaselineSizeBytes
        NormalizedSha256   = $BaselineNormalizedSha
        MaskRanges         = $BaselineMaskRanges
        Path               = $Path
        PathRelative       = Get-RepoRelativePath $Path
        FileSha256         = $fileSha
        FileSizeBytes      = $fileSize
        FileNormalizedSha256 = $fileNormalized
    }
}

# 重读记录并和当前文件逐项对照。路径/时间/大小/哈希任一矛盾即 INCONCLUSIVE。
function Assert-RecordedArtifactConsistency($Record, [string]$Label) {
    if ($null -eq $Record) {
        Inconclusive ($Label + ' identity record is null')
    }
    if ([string]$Record.mode -ne $Label) {
        Inconclusive ('record mode contradiction: expected ' + $Label + ' but record says ' + [string]$Record.mode)
    }
    if ($null -eq $Record.artifact) {
        Inconclusive ($Label + ' identity record has no artifact object')
    }

    $recordedPath = [string]$Record.artifact.absolutePath
    if ([string]::IsNullOrWhiteSpace($recordedPath)) {
        Inconclusive ($Label + ' identity record artifact.absolutePath is missing')
    }
    $recordedPath = [System.IO.Path]::GetFullPath($recordedPath)
    $live = Get-StableFileIdentity $recordedPath ($Label + ' recorded artifact')

    if ($null -eq $Record.artifact.sizeBytes -or
        [string]::IsNullOrWhiteSpace([string]$Record.artifact.sha256) -or
        [string]::IsNullOrWhiteSpace([string]$Record.artifact.lastWriteUtc) -or
        [string]::IsNullOrWhiteSpace([string]$Record.artifact.sampledAtUtc) -or
        -not [bool]$Record.artifact.exists) {
        Inconclusive ($Label + ' artifact identity fields are incomplete (exists/size/sha256/lastWriteUtc/sampledAtUtc).')
    }

    if (-not [string]::Equals($recordedPath, $live.Path, [System.StringComparison]::OrdinalIgnoreCase)) {
        Inconclusive ('path contradiction: record absolutePath=' + $recordedPath + ' live=' + $live.Path)
    }
    $expectedRelative = Get-RepoRelativePath $live.Path
    if (-not [string]::Equals([string]$Record.artifact.path, $expectedRelative, [System.StringComparison]::OrdinalIgnoreCase)) {
        Inconclusive ('path contradiction: record path=' + [string]$Record.artifact.path + ' live relative=' + $expectedRelative)
    }
    if ([int64]$Record.artifact.sizeBytes -ne $live.SizeBytes) {
        Inconclusive ('size contradiction: record=' + [string]$Record.artifact.sizeBytes + ' live=' + $live.SizeBytes)
    }
    if (-not [string]::Equals([string]$Record.artifact.sha256, $live.Sha256, [System.StringComparison]::OrdinalIgnoreCase)) {
        Inconclusive ('sha256 contradiction: record=' + [string]$Record.artifact.sha256 + ' live=' + $live.Sha256)
    }
    $recordedIndependent = [string]$Record.artifact.sha256Independent
    if (-not [string]::IsNullOrWhiteSpace($recordedIndependent)) {
        if (-not [string]::Equals($recordedIndependent, $live.Sha256Independent, [System.StringComparison]::OrdinalIgnoreCase)) {
            Inconclusive ('independent sha256 contradiction: record=' + $recordedIndependent + ' live=' + $live.Sha256Independent)
        }
    } elseif ($Label -eq 'record' -and [bool]$Record.build.publishAllowed) {
        Inconclusive 'record claims publishAllowed=true without artifact.sha256Independent'
    }
    $recordedLastWrite = ConvertTo-IsoUtcText $Record.artifact.lastWriteUtc
    $recordedSampledAt = ConvertTo-IsoUtcText $Record.artifact.sampledAtUtc
    $recordedGeneratedAt = ConvertTo-IsoUtcText $Record.generatedAtUtc
    if (-not [string]::Equals($recordedLastWrite, $live.LastWriteUtc, [System.StringComparison]::OrdinalIgnoreCase)) {
        Inconclusive ('time contradiction: record lastWriteUtc=' + $recordedLastWrite + ' live=' + $live.LastWriteUtc)
    }

    $sampledAt = ConvertFrom-IsoUtc $recordedSampledAt ($Label + ' artifact.sampledAtUtc')
    $generatedAt = ConvertFrom-IsoUtc $recordedGeneratedAt ($Label + ' generatedAtUtc')
    $lastWrite = ConvertFrom-IsoUtc $recordedLastWrite ($Label + ' artifact.lastWriteUtc')
    if ($sampledAt.AddMinutes(5) -lt $lastWrite) {
        Inconclusive ('time contradiction: sampledAtUtc precedes lastWriteUtc by more than 5 minutes (' + $recordedSampledAt + ' < ' + $recordedLastWrite + ')')
    }
    if ($generatedAt -lt $sampledAt) {
        Inconclusive ('time contradiction: generatedAtUtc precedes sampledAtUtc (' + $recordedGeneratedAt + ' < ' + $recordedSampledAt + ')')
    }

    if ($Label -eq 'snapshot') {
        if (-not [bool]$Record.artifact.readOnly) {
            Inconclusive 'snapshot record declares readOnly=false'
        }
        if (-not $live.ReadOnly) {
            Inconclusive ('snapshot file is not read-only: ' + $live.Path)
        }
        if ($null -eq $Record.sourceArtifact) {
            Inconclusive 'snapshot record has no sourceArtifact object'
        }
        if ([int64]$Record.sourceArtifact.sizeBytes -ne $live.SizeBytes) {
            Inconclusive ('snapshot source size contradicts snapshot size: source=' + [string]$Record.sourceArtifact.sizeBytes + ' snapshot=' + $live.SizeBytes)
        }
        if (-not [string]::Equals([string]$Record.sourceArtifact.sha256, $live.Sha256, [System.StringComparison]::OrdinalIgnoreCase)) {
            Inconclusive ('snapshot source sha256 contradicts snapshot sha256: source=' + [string]$Record.sourceArtifact.sha256 + ' snapshot=' + $live.Sha256)
        }
        if (-not [string]::Equals((ConvertTo-IsoUtcText $Record.sourceArtifact.lastWriteUtc), $live.LastWriteUtc, [System.StringComparison]::OrdinalIgnoreCase)) {
            Inconclusive ('snapshot source mtime contradicts snapshot mtime: source=' + (ConvertTo-IsoUtcText $Record.sourceArtifact.lastWriteUtc) + ' snapshot=' + $live.LastWriteUtc)
        }
        if ($null -eq $Record.verdict -or -not [bool]$Record.verdict.sourceMatchesSnapshot) {
            Inconclusive 'snapshot record verdict.sourceMatchesSnapshot is not true'
        }
    }

    if ($Label -eq 'record') {
        if ($null -eq $Record.build -or $null -eq $Record.source -or $null -eq $Record.expected) {
            Inconclusive 'record is missing build/source/expected objects'
        }
        if ([string]::IsNullOrWhiteSpace([string]$Record.build.command)) {
            Inconclusive 'record build.command is missing'
        }
        if ($null -eq $Record.build.exitCode -or [int]$Record.build.exitCode -ne 0) {
            Inconclusive 'record was written with a non-zero or missing build exit code'
        }
        if ([string]::IsNullOrWhiteSpace([string]$Record.build.startedAtUtc)) {
            Inconclusive 'record build.startedAtUtc is missing'
        }
        $null = ConvertFrom-IsoUtc ([string]$Record.build.startedAtUtc) 'record build.startedAtUtc'
        if ([string]$Record.source.gitHead -notmatch '^[0-9a-f]{40}([0-9a-f]{24})?$') {
            Inconclusive ('record source.gitHead is invalid: ' + [string]$Record.source.gitHead)
        }
        if ([string]$Record.source.firmwareUpstreamHead -notmatch '^[0-9a-f]{40}([0-9a-f]{24})?$') {
            Inconclusive ('record source.firmwareUpstreamHead is invalid: ' + [string]$Record.source.firmwareUpstreamHead)
        }
        if ([int64]$Record.expected.sizeBytes -ne $BaselineSizeBytes) {
            Inconclusive ('record expected.sizeBytes disagrees with the fixed baseline: ' + [string]$Record.expected.sizeBytes)
        }
        if (-not [string]::Equals([string]$Record.expected.sha256, $BaselineSha, [System.StringComparison]::OrdinalIgnoreCase)) {
            Inconclusive ('record expected.sha256 disagrees with the fixed baseline: ' + [string]$Record.expected.sha256)
        }
        if ([string]$Record.expected.normalizedSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
            -not [string]::Equals([string]$Record.expected.normalizedSha256, $BaselineNormalizedSha, [System.StringComparison]::OrdinalIgnoreCase)) {
            Inconclusive ('record expected.normalizedSha256 disagrees with the fixed content anchor: ' + [string]$Record.expected.normalizedSha256)
        }
        if ([string]$Record.artifact.normalizedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
            Inconclusive ('record artifact.normalizedSha256 is missing or invalid: ' + [string]$Record.artifact.normalizedSha256)
        }
        if ($null -eq $Record.artifact.normalizedMaskRanges -or @($Record.artifact.normalizedMaskRanges).Count -ne $BaselineMaskRanges.Count) {
            Inconclusive 'record artifact.normalizedMaskRanges is missing or has the wrong count'
        }
        for ($index = 0; $index -lt $BaselineMaskRanges.Count; $index++) {
            $expectedRange = $BaselineMaskRanges[$index]
            $actualRange = @($Record.artifact.normalizedMaskRanges)[$index]
            if ($null -eq $actualRange.start -or $null -eq $actualRange.end -or
                [int]$actualRange.start -ne $expectedRange.Start -or
                [int]$actualRange.end -ne $expectedRange.End) {
                Inconclusive ('record artifact.normalizedMaskRanges[' + $index + '] disagrees with the fixed content anchor')
            }
        }
        if ([bool]$Record.build.publishAllowed -and
            -not [string]::Equals([string]$Record.artifact.normalizedSha256, $BaselineNormalizedSha, [System.StringComparison]::OrdinalIgnoreCase)) {
            Inconclusive 'record claims publishAllowed=true with a different normalized content hash'
        }
        if ($null -eq $Record.provenance) {
            Inconclusive 'record has no provenance object'
        }
        if ([bool]$Record.build.publishAllowed) {
            if (-not [bool]$Record.build.artifactFresh) {
                Inconclusive 'record claims publishAllowed=true with artifactFresh=false'
            }
            if (-not [bool]$Record.verdict.contentMatches) {
                Inconclusive 'record claims publishAllowed=true with contentMatches=false'
            }
            if (-not [bool]$Record.provenance.verified) {
                Inconclusive 'record claims publishAllowed=true without verified external provenance'
            }
            if (-not [bool]$Record.source.upstreamVerified) {
                Inconclusive 'record claims publishAllowed=true without a verified firmware upstream HEAD'
            }
        }
    }

    return $live
}

function Write-IdentityRecord($Record, [string]$Label) {
    $json = $Record | ConvertTo-Json -Depth 10

    # 先验证内存对象，再验证落盘临时文件，最后原子替换。
    try {
        $parsed = $json | ConvertFrom-Json
    } catch {
        Inconclusive ('cannot serialize identity record: ' + $_.Exception.Message)
    }
    Assert-RecordedArtifactConsistency $parsed $Label | Out-Null

    $identityDir = Split-Path -Parent $IdentityPath
    if (-not (Test-Path -LiteralPath $identityDir -PathType Container)) {
        New-Item -ItemType Directory -Path $identityDir -Force | Out-Null
    }

    $tempPath = $IdentityPath + '.tmp-' + [Guid]::NewGuid().ToString('N')
    try {
        [System.IO.File]::WriteAllText($tempPath, $json + [Environment]::NewLine, $Utf8NoBom)
        $fromDisk = Get-Content -LiteralPath $tempPath -Raw -Encoding UTF8 | ConvertFrom-Json
        Assert-RecordedArtifactConsistency $fromDisk $Label | Out-Null

        if (Test-Path -LiteralPath $IdentityPath -PathType Leaf) {
            $existing = Get-Item -LiteralPath $IdentityPath -Force
            if ($existing.IsReadOnly) {
                $existing.IsReadOnly = $false
            }
        }
        Move-Item -LiteralPath $tempPath -Destination $IdentityPath -Force
    } catch {
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
        Inconclusive ('failed to write identity record: ' + $_.Exception.Message)
    }

    try {
        $finalRecord = Get-Content -LiteralPath $IdentityPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Inconclusive ('identity record was written but cannot be re-read: ' + $_.Exception.Message)
    }
    Assert-RecordedArtifactConsistency $finalRecord $Label | Out-Null
    Write-Host ('record:               ' + $IdentityPath)
    Write-Host 'record_written:       true'
}

try {
    # -----------------------------------------------------------------------
    # 参数与路径解析；路径矛盾在采样前就拒绝。
    # -----------------------------------------------------------------------
    $resolvedArtifactPath = ''
    if ($PSBoundParameters.ContainsKey('ArtifactPath') -and -not [string]::IsNullOrWhiteSpace($ArtifactPath)) {
        $resolvedArtifactPath = Resolve-RepoPath $ArtifactPath
    }
    if ($PSBoundParameters.ContainsKey('FirmwarePath') -and -not [string]::IsNullOrWhiteSpace($FirmwarePath)) {
        $legacyPath = Resolve-RepoPath $FirmwarePath
        if ($resolvedArtifactPath -and -not (Test-SamePath $resolvedArtifactPath $legacyPath)) {
            Inconclusive 'path contradiction: -ArtifactPath and -FirmwarePath resolve to different files.'
        }
        $resolvedArtifactPath = $legacyPath
    }
    if ([string]::IsNullOrWhiteSpace($resolvedArtifactPath)) {
        if ($Mode -eq 'audit') {
            # audit 从 identity 记录里取路径；可选 -ArtifactPath 仅用于交叉核对。
        } else {
            Inconclusive ("-Mode $Mode requires -ArtifactPath (or legacy -FirmwarePath); refusing to default to the stale G1 delivery copy. Use the G1 delivery path explicitly, or the BUILD.md .pio build output for a fresh build.")
        }
    } else {
        $resolvedArtifactPath = [System.IO.Path]::GetFullPath($resolvedArtifactPath)
    }

    $artifactRole = if ([string]::IsNullOrWhiteSpace($resolvedArtifactPath)) { '' } else { Get-ArtifactRole $resolvedArtifactPath }

    $expectedShaValue = ''
    $expectedShaSource = ''
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha)) {
        $expectedShaValue = $ExpectedSha.Trim().ToLowerInvariant()
        $expectedShaSource = 'cli:-ExpectedSha'
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedShaOverride)) {
        $overrideValue = $ExpectedShaOverride.Trim().ToLowerInvariant()
        if ($expectedShaValue -and $expectedShaValue -ne $overrideValue) {
            Inconclusive 'external expectation contradiction: -ExpectedSha and -ExpectedShaOverride differ.'
        }
        $expectedShaValue = $overrideValue
        $expectedShaSource = 'cli:-ExpectedShaOverride(legacy)'
    }

    Write-Host '== SayAll Bridge firmware identity check =='
    Write-Host ('mode:                 ' + $Mode)
    Write-Host ('artifact:             ' + $resolvedArtifactPath)

    switch ($Mode) {
        'baseline' {
            # baseline 只认固定 G1 交付基线；外部期望值必须走 verify，避免把任意
            # SHA 当作“基线”从而把不一致的产物判成 PASS。
            if ($expectedShaValue) {
                Inconclusive '-Mode baseline compares only against the fixed G1 baseline; -ExpectedSha/-ExpectedShaOverride are not allowed. Use -Mode verify.'
            }
            if (-not $PSBoundParameters.ContainsKey('ArtifactOrigin') -or [string]::IsNullOrWhiteSpace($ArtifactOrigin)) {
                Inconclusive '-Mode baseline requires -ArtifactOrigin delivery (the G1 delivery artifact); use -Mode build-equivalence for a fresh build output. Refusing to guess from a default path.'
            }
            if ($ArtifactOrigin -ne 'delivery') {
                Inconclusive '-Mode baseline only verifies the G1 delivery artifact; use -Mode build-equivalence or -Mode record for a build output.'
            }

            $buildExitCodeProvided = $PSBoundParameters.ContainsKey('BuildExitCode')
            if ($buildExitCodeProvided -and $BuildExitCode -ne 0) {
                $artifactExists = Test-Path -LiteralPath $resolvedArtifactPath -PathType Leaf
                Write-Host ('build_exit_code:      ' + $BuildExitCode)
                Write-Host ('artifact_exists:      ' + $artifactExists.ToString().ToLowerInvariant())
                Write-Host 'publish_allowed:      false'
                if ($artifactExists) {
                    Write-Host 'stale_artifact:       true'
                } else {
                    Write-Host 'stale_artifact:       false'
                }
                Fail 'build failed; refusing to validate or publish the existing firmware.bin.'
            }

            $baseline = Get-FixedBaseline $BaselinePath
            $artifact = Get-StableFileIdentity $resolvedArtifactPath 'artifact'
            $shaMatches = $artifact.Sha256 -eq $baseline.Sha256
            $sizeMatches = $artifact.SizeBytes -eq $baseline.SizeBytes
            $baselineMatch = $shaMatches -and $sizeMatches
            $provenance = Get-ExternalProvenance $ProvenancePath
            $publishAllowed = $baselineMatch -and $provenance.Verified

            Write-Host ('artifact_role:        ' + $artifactRole)
            Write-Host 'artifact_exists:      true'
            Write-Host ('actual_sha256:        ' + $artifact.Sha256)
            Write-Host ('actual_sha256_indep:  ' + $artifact.Sha256Independent)
            Write-Host ('expected_sha256:      ' + $baseline.Sha256)
            Write-Host 'expected_source:      fixed-g1-baseline+file'
            Write-Host ('baseline_record:      ' + $baseline.Path)
            Write-Host ('baseline_file_sha256: ' + $baseline.FileSha256)
            Write-Host ('baseline_file_size:   ' + $baseline.FileSizeBytes)
            Write-Host ('actual_size_bytes:    ' + $artifact.SizeBytes)
            Write-Host ('expected_size_bytes:  ' + $baseline.SizeBytes)
            Write-Host ('last_write_utc:       ' + $artifact.LastWriteUtc)
            Write-Host ('sampled_at_utc:       ' + $artifact.SampledAtUtc)
            Write-Host ('sha_matches:          ' + $shaMatches.ToString().ToLowerInvariant())
            Write-Host ('size_matches:         ' + $sizeMatches.ToString().ToLowerInvariant())
            Write-Host ('provenance:           ' + $(if ($provenance.Verified) { 'verified' } else { 'unverified' }))
            Write-Host ('provenance_reason:    ' + $provenance.Reason)
            Write-Host ('publish_allowed:      ' + $publishAllowed.ToString().ToLowerInvariant())
            if ($buildExitCodeProvided) {
                Write-Host ('build_exit_code:      ' + $BuildExitCode)
            }

            if (-not $baselineMatch) {
                Fail 'artifact does not match the fixed G1 baseline (sha256 or size mismatch).'
            }
            if (-not $provenance.Verified) {
                Inconclusive 'artifact matches the local G1 anchor, but external delivery provenance is unverified; refusing to claim G1 acceptance.'
            }
            Write-Verdict 'PASS'
            exit 0
        }

        'verify' {
            if (-not $expectedShaValue) {
                Inconclusive '-Mode verify requires -ExpectedSha from an external source; refusing to derive it from the file.'
            }
            if ($expectedShaValue -notmatch '^[0-9a-f]{64}$') {
                Inconclusive ('-ExpectedSha must be exactly 64 hex characters: ' + $expectedShaValue)
            }

            $artifact = Get-StableFileIdentity $resolvedArtifactPath 'artifact'
            $shaMatches = $artifact.Sha256 -eq $expectedShaValue

            Write-Host 'artifact_exists:      true'
            Write-Host ('artifact_role:        ' + $artifactRole)
            Write-Host ('expected_sha256:      ' + $expectedShaValue)
            Write-Host ('expected_source:      ' + $expectedShaSource)
            Write-Host ('actual_sha256:        ' + $artifact.Sha256)
            Write-Host ('actual_sha256_indep:  ' + $artifact.Sha256Independent)
            Write-Host ('actual_size_bytes:    ' + $artifact.SizeBytes)
            Write-Host ('last_write_utc:       ' + $artifact.LastWriteUtc)
            Write-Host ('sampled_at_utc:       ' + $artifact.SampledAtUtc)
            Write-Host ('sha_matches:          ' + $shaMatches.ToString().ToLowerInvariant())

            if (-not $shaMatches) {
                Fail 'artifact sha256 does not match the external expected value.'
            }
            Write-Verdict 'PASS'
            exit 0
        }

        'record' {
            if (-not $PSBoundParameters.ContainsKey('BuildExitCode')) {
                Inconclusive '-Mode record requires the real build exit code via -BuildExitCode.'
            }
            if ($expectedShaValue) {
                Inconclusive '-Mode record does not accept -ExpectedSha/-ExpectedShaOverride; expected identity comes from the fixed baseline.'
            }
            if ($PSBoundParameters.ContainsKey('ArtifactOrigin') -and $ArtifactOrigin -ne 'build') {
                Inconclusive '-Mode record requires a build output; -ArtifactOrigin must be build (or omitted).'
            }
            if ($artifactRole -like 'g1-delivery*') {
                Write-Host 'record_written:       false'
                Inconclusive '-Mode record refuses the G1 delivery artifact path; use -Mode snapshot to capture a delivery artifact, or point -ArtifactPath at the BUILD.md build output.'
            }
            if ([string]::IsNullOrWhiteSpace($BuildStartedAtUtc)) {
                Write-Host 'record_written:       false'
                Inconclusive '-Mode record requires -BuildStartedAtUtc so the artifact can be tied to this build.'
            }
            $buildStartedAt = ConvertFrom-IsoUtc $BuildStartedAtUtc 'build start'
            $nowUtc = (Get-Date).ToUniversalTime()
            if ($buildStartedAt -gt $nowUtc.AddMinutes(5)) {
                Write-Host 'record_written:       false'
                Inconclusive 'build start time is in the future.'
            }
            if ($buildStartedAt -lt $nowUtc.AddMinutes(-$MaxBuildAgeMinutes)) {
                Write-Host 'record_written:       false'
                Inconclusive ('build start time is older than ' + $MaxBuildAgeMinutes + ' minutes; refusing to treat this as a current build.')
            }

            if ($BuildExitCode -ne 0) {
                $artifactExists = Test-Path -LiteralPath $resolvedArtifactPath -PathType Leaf
                Write-Host ('build_exit_code:      ' + $BuildExitCode)
                Write-Host ('artifact_exists:      ' + $artifactExists.ToString().ToLowerInvariant())
                Write-Host 'record_written:       false'
                Write-Host 'publish_allowed:      false'
                if ($artifactExists) {
                    Write-Host 'stale_artifact:       true'
                } else {
                    Write-Host 'stale_artifact:       false'
                }
                Fail 'build failed; refusing to write an identity record or publish the existing firmware.bin.'
            }

            if ([string]::IsNullOrWhiteSpace($BuildCommand)) {
                Write-Host 'record_written:       false'
                Inconclusive '-Mode record with a successful build requires -BuildCommand so the recorded identity is reproducible.'
            }

            $baseline = Get-FixedBaseline $BaselinePath
            $normalized = Get-NormalizedFirmwareIdentity $resolvedArtifactPath 'artifact'
            $artifact = $normalized.Artifact
            $sourceIdentity = Get-FirmwareSourceIdentity
            if (-not $sourceIdentity.RepoHeadVerified) {
                Write-Host 'record_written:       false'
                Inconclusive 'cannot resolve a valid parent repository HEAD; refusing to write an identity record.'
            }
            if (-not $sourceIdentity.UpstreamVerified) {
                Write-Host 'record_written:       false'
                Inconclusive ('cannot resolve a valid firmware upstream HEAD; refusing to write an identity record: ' + $sourceIdentity.Reason)
            }

            $artifactMtime = ConvertFrom-IsoUtc $artifact.LastWriteUtc 'artifact lastWriteUtc'
            $artifactFresh = ($artifactMtime -ge $buildStartedAt.AddMinutes(-5)) -and ($artifactMtime -le $nowUtc.AddMinutes(5))
            if (-not $artifactFresh) {
                Write-Host ('build_started_at_utc: ' + $buildStartedAt.ToString('o'))
                Write-Host ('artifact_last_write:  ' + $artifact.LastWriteUtc)
                Write-Host 'record_written:       false'
                Write-Host 'publish_allowed:      false'
                Write-Host 'stale_artifact:       true'
                Inconclusive 'artifact mtime predates the claimed build start; refusing to record a stale artifact as this build.'
            }

            $provenance = Get-ExternalProvenance $ProvenancePath
            $fullShaMatches = $artifact.Sha256 -eq $baseline.Sha256
            $sizeMatches = $artifact.SizeBytes -eq $baseline.SizeBytes
            $contentMatch = $normalized.SizeMatches -and ($normalized.NormalizedSha256 -eq $baseline.NormalizedSha256)
            $publishAllowed = $contentMatch -and $artifactFresh -and $provenance.Verified -and $sourceIdentity.UpstreamVerified

            # G0 未决时 firmware/sayall-bridge 可能是本地忽略目录：如实记录 tracked/ignored，
            # 避免把“git status 看不到”误报成 clean。
            $sourceTracked = $null
            try {
                $trackedLines = @(& git -C $RepoRoot ls-files -- 'firmware/sayall-bridge' 2>$null)
                if ($LASTEXITCODE -eq 0) {
                    $sourceTracked = ($trackedLines.Count -gt 0)
                }
            } catch {
                $sourceTracked = $null
            }
            $sourceIgnored = $null
            try {
                & git -C $RepoRoot check-ignore -q -- 'firmware/sayall-bridge' 2>$null
                $sourceIgnored = ($LASTEXITCODE -eq 0)
            } catch {
                $sourceIgnored = $null
            }
            $sourceDirty = $null
            if ($sourceTracked -eq $true) {
                try {
                    $statusLines = @(& git -C $RepoRoot status --porcelain -- 'firmware/sayall-bridge' 2>$null)
                    if ($LASTEXITCODE -eq 0) {
                        $sourceDirty = ($statusLines.Count -gt 0)
                    }
                } catch {
                    $sourceDirty = $null
                }
            }

            $generatedAt = (Get-Date).ToUniversalTime().ToString('o')
            $verdictResult = if ($publishAllowed) { 'RECORDED' } elseif (-not $contentMatch) { 'MISMATCH' } else { 'UNPROVEN' }

            $record = [ordered]@{
                schemaVersion = 2
                generatedAtUtc = $generatedAt
                mode = 'record'
                source = [ordered]@{
                    path = 'firmware/sayall-bridge'
                    gitHead = $sourceIdentity.RepoHead
                    firmwareUpstreamHead = $sourceIdentity.FirmwareUpstreamHead
                    firmwareUpstreamPath = $sourceIdentity.FirmwareUpstreamPath
                    firmwareWorktreeDirty = $sourceIdentity.FirmwareWorktreeDirty
                    upstreamVerified = $sourceIdentity.UpstreamVerified
                    gitTracked = $sourceTracked
                    gitIgnored = $sourceIgnored
                    gitDirty = $sourceDirty
                    note = 'local experimental copy; not versioned while G0 (upstream license) is unresolved'
                }
                build = [ordered]@{
                    command = $BuildCommand
                    commandSource = 'cli:-BuildCommand'
                    exitCode = $BuildExitCode
                    exitCodeProvided = $true
                    startedAtUtc = $buildStartedAt.ToString('o')
                    maxBuildAgeMinutes = $MaxBuildAgeMinutes
                    artifactFresh = $artifactFresh
                    publishAllowed = $publishAllowed
                }
                artifact = [ordered]@{
                    path = $artifact.PathRelative
                    absolutePath = $artifact.Path
                    role = $artifactRole
                    exists = $true
                    sizeBytes = $artifact.SizeBytes
                    sha256 = $artifact.Sha256
                    sha256Independent = $artifact.Sha256Independent
                    sha256Method = $artifact.Sha256Method
                    normalizedSha256 = $normalized.NormalizedSha256
                    normalizedMaskRanges = $BaselineMaskRangesJson
                    lastWriteUtc = $artifact.LastWriteUtc
                    sampledAtUtc = $artifact.SampledAtUtc
                    readOnly = $artifact.ReadOnly
                }
                expected = [ordered]@{
                    sha256 = $baseline.Sha256
                    sizeBytes = $baseline.SizeBytes
                    normalizedSha256 = $baseline.NormalizedSha256
                    normalizedMaskRanges = $BaselineMaskRangesJson
                    source = 'baseline:G1+file'
                    baselinePath = $baseline.PathRelative
                    baselineSha256 = $baseline.FileSha256
                    baselineFileVerified = $true
                }
                provenance = [ordered]@{
                    path = $provenance.Path
                    pathRelative = $provenance.PathRelative
                    verified = $provenance.Verified
                    reason = $provenance.Reason
                    sourceType = $provenance.SourceType
                    sourceReference = $provenance.SourceReference
                    method = $provenance.Method
                    verifiedBy = $provenance.VerifiedBy
                    verifiedAtUtc = $provenance.VerifiedAtUtc
                }
                verdict = [ordered]@{
                    shaMatches = $fullShaMatches
                    sizeMatches = $sizeMatches
                    contentMatches = $contentMatch
                    artifactFresh = $artifactFresh
                    provenanceVerified = $provenance.Verified
                    baselineMatch = $contentMatch
                    result = $verdictResult
                }
            }

            Write-IdentityRecord $record 'record'

            Write-Host ('source_git_head:      ' + $sourceIdentity.RepoHead)
            Write-Host ('source_fw_upstream:   ' + $sourceIdentity.FirmwareUpstreamHead)
            Write-Host ('source_fw_path:       ' + $sourceIdentity.FirmwareUpstreamPath)
            if ($null -eq $sourceIdentity.FirmwareWorktreeDirty) {
                Write-Host 'source_fw_dirty:      <unknown>'
            } else {
                Write-Host ('source_fw_dirty:      ' + $sourceIdentity.FirmwareWorktreeDirty.ToString().ToLowerInvariant())
            }
            if ($null -eq $sourceTracked) {
                Write-Host 'source_git_tracked:   <unknown>'
            } else {
                Write-Host ('source_git_tracked:   ' + $sourceTracked.ToString().ToLowerInvariant())
            }
            if ($null -eq $sourceIgnored) {
                Write-Host 'source_git_ignored:   <unknown>'
            } else {
                Write-Host ('source_git_ignored:   ' + $sourceIgnored.ToString().ToLowerInvariant())
            }
            if ($null -eq $sourceDirty) {
                Write-Host 'source_git_dirty:     <not-tracked>'
            } else {
                Write-Host ('source_git_dirty:     ' + $sourceDirty.ToString().ToLowerInvariant())
            }
            Write-Host ('build_command:        ' + $BuildCommand)
            Write-Host ('build_exit_code:      ' + $BuildExitCode)
            Write-Host ('build_started_at_utc: ' + $buildStartedAt.ToString('o'))
            Write-Host ('artifact_role:        ' + $artifactRole)
            Write-Host ('artifact_sha256:      ' + $artifact.Sha256)
            Write-Host ('artifact_sha256_indep: ' + $artifact.Sha256Independent)
            Write-Host ('artifact_normalized:  ' + $normalized.NormalizedSha256)
            Write-Host ('artifact_size_bytes:  ' + $artifact.SizeBytes)
            Write-Host ('artifact_last_write:  ' + $artifact.LastWriteUtc)
            Write-Host ('sampled_at_utc:       ' + $artifact.SampledAtUtc)
            Write-Host ('full_sha_matches:     ' + $fullShaMatches.ToString().ToLowerInvariant())
            Write-Host ('content_matches:      ' + $contentMatch.ToString().ToLowerInvariant())
            Write-Host ('artifact_fresh:       ' + $artifactFresh.ToString().ToLowerInvariant())
            Write-Host ('provenance:           ' + $(if ($provenance.Verified) { 'verified' } else { 'unverified' }))
            Write-Host ('provenance_reason:    ' + $provenance.Reason)
            Write-Host ('publish_allowed:      ' + $publishAllowed.ToString().ToLowerInvariant())
            Write-Host ('record_result:        ' + $verdictResult)

            if (-not $contentMatch) {
                Write-Host 'warning:              build content differs from the fixed G1 content anchor; do not publish without review.' -ForegroundColor Yellow
                Write-Verdict 'FAIL'
                exit 1
            }
            if (-not $publishAllowed) {
                Write-Verdict 'INCONCLUSIVE'
                exit 1
            }
            Write-Verdict 'RECORDED'
            exit 0
        }

        'build-equivalence' {
            if ($expectedShaValue) {
                Inconclusive '-Mode build-equivalence does not accept -ExpectedSha/-ExpectedShaOverride; use -Mode verify for an arbitrary external SHA.'
            }
            if ($PSBoundParameters.ContainsKey('ArtifactOrigin') -and $ArtifactOrigin -ne 'build') {
                Inconclusive '-Mode build-equivalence requires a build output; -ArtifactOrigin must be build (or omitted).'
            }
            if (-not $PSBoundParameters.ContainsKey('BuildExitCode')) {
                Inconclusive '-Mode build-equivalence requires the real -BuildExitCode.'
            }
            if ($BuildExitCode -ne 0) {
                Write-Host ('build_exit_code:      ' + $BuildExitCode)
                Write-Host 'publish_allowed:      false'
                Fail 'build failed; refusing to validate a build output.'
            }
            if ($artifactRole -like 'g1-delivery*') {
                Inconclusive '-Mode build-equivalence is for a fresh build output; use -Mode baseline for the G1 delivery artifact.'
            }

            $baseline = Get-FixedBaseline $BaselinePath
            $normalized = Get-NormalizedFirmwareIdentity $resolvedArtifactPath 'build artifact'
            $artifact = $normalized.Artifact
            $contentMatch = $normalized.SizeMatches -and ($normalized.NormalizedSha256 -eq $baseline.NormalizedSha256)
            $provenance = Get-ExternalProvenance $ProvenancePath
            $publishAllowed = $contentMatch -and $provenance.Verified

            Write-Host ('artifact_role:        ' + $artifactRole)
            Write-Host ('artifact_sha256:      ' + $artifact.Sha256)
            Write-Host ('artifact_sha256_indep: ' + $artifact.Sha256Independent)
            Write-Host ('normalized_sha256:    ' + $normalized.NormalizedSha256)
            Write-Host ('expected_normalized:  ' + $baseline.NormalizedSha256)
            Write-Host ('artifact_size_bytes:  ' + $artifact.SizeBytes)
            Write-Host ('expected_size_bytes:  ' + $baseline.SizeBytes)
            Write-Host ('mask_ranges:          ' + (($BaselineMaskRanges | ForEach-Object { $_.Start.ToString() + '-' + $_.End.ToString() }) -join ','))
            Write-Host ('content_matches:      ' + $contentMatch.ToString().ToLowerInvariant())
            Write-Host ('provenance:           ' + $(if ($provenance.Verified) { 'verified' } else { 'unverified' }))
            Write-Host ('provenance_reason:    ' + $provenance.Reason)
            Write-Host ('publish_allowed:      ' + $publishAllowed.ToString().ToLowerInvariant())

            if (-not $normalized.SizeMatches) {
                Fail 'build output size differs from the G1 content anchor.'
            }
            if (-not $contentMatch) {
                Fail 'build output content differs from the G1 content anchor outside the documented ELF/checksum mask.'
            }
            if (-not $provenance.Verified) {
                Inconclusive 'build content matches the local G1 content anchor, but external provenance is unverified; refusing to claim G1 acceptance.'
            }
            Write-Verdict 'PASS'
            exit 0
        }

        'audit' {
            if (-not (Test-Path -LiteralPath $IdentityPath -PathType Leaf)) {
                Inconclusive ('identity record is missing: ' + $IdentityPath)
            }
            try {
                $record = Get-Content -LiteralPath $IdentityPath -Raw -Encoding UTF8 | ConvertFrom-Json
            } catch {
                Inconclusive ('cannot parse identity record: ' + $_.Exception.Message)
            }
            $recordMode = [string]$record.mode
            Write-Host ('record:               ' + $IdentityPath)
            Write-Host ('record_mode:          ' + $recordMode)
            if ($recordMode -eq 'invalidated') {
                Write-Host ('invalidation_reason:  ' + [string]$record.invalidationReason)
                Write-Host 'publish_allowed:      false'
                Write-Verdict 'INVALIDATED'
                exit 1
            }
            if ($recordMode -notin @('record', 'snapshot')) {
                Inconclusive ('identity record mode is not auditable: ' + $recordMode)
            }
            $live = Assert-RecordedArtifactConsistency $record $recordMode
            if (-not [string]::IsNullOrWhiteSpace($resolvedArtifactPath) -and
                -not (Test-SamePath $resolvedArtifactPath ([string]$record.artifact.absolutePath))) {
                Inconclusive 'audit path contradiction: -ArtifactPath does not match the recorded artifact path.'
            }

            Write-Host ('artifact:             ' + $live.Path)
            Write-Host ('artifact_sha256:      ' + $live.Sha256)
            Write-Host ('artifact_sha256_indep: ' + $live.Sha256Independent)
            if ($recordMode -eq 'record') {
                $publishAllowed = [bool]$record.build.publishAllowed
                Write-Host ('publish_allowed:      ' + $publishAllowed.ToString().ToLowerInvariant())
                if ($publishAllowed) {
                    Write-Verdict 'PASS'
                    exit 0
                }
                Write-Verdict 'FAIL'
                exit 1
            }
            Write-Host 'publish_allowed:      n/a'
            Write-Verdict 'PASS'
            exit 0
        }

        'snapshot' {
            if ($expectedShaValue) {
                Inconclusive '-Mode snapshot does not accept -ExpectedSha/-ExpectedShaOverride.'
            }

            $source = Get-StableFileIdentity $resolvedArtifactPath 'source artifact'
            $snapshotFullPath = ''
            if (-not [string]::IsNullOrWhiteSpace($SnapshotPath)) {
                $snapshotFullPath = Resolve-RepoPath $SnapshotPath
            } else {
                $sourceMtime = ConvertFrom-IsoUtc $source.LastWriteUtc 'source artifact lastWriteUtc'
                $snapshotFullPath = Join-Path $DefaultSnapshotDirectory ('firmware-' + $sourceMtime.ToString('yyyyMMddTHHmmssZ') + '-' + $source.Sha256.Substring(0, 12) + '.bin')
            }
            $snapshotFullPath = [System.IO.Path]::GetFullPath($snapshotFullPath)

            if (Test-SamePath $snapshotFullPath $source.Path) {
                Inconclusive 'path contradiction: snapshot path resolves to the source artifact itself.'
            }

            $snapshotDirectory = Split-Path -Parent $snapshotFullPath
            if ([string]::IsNullOrWhiteSpace($snapshotDirectory)) {
                Inconclusive ('path contradiction: snapshot path has no parent directory: ' + $snapshotFullPath)
            }

            $snapshot = $null
            if (Test-Path -LiteralPath $snapshotFullPath -PathType Leaf) {
                $existingSnapshot = Get-StableFileIdentity $snapshotFullPath 'existing snapshot'
                if ($existingSnapshot.SizeBytes -ne $source.SizeBytes -or
                    $existingSnapshot.Sha256 -ne $source.Sha256 -or
                    $existingSnapshot.LastWriteUtc -ne $source.LastWriteUtc) {
                    Inconclusive ('snapshot path already exists with a different identity; refusing to overwrite: ' + $snapshotFullPath)
                }
                if (-not $existingSnapshot.ReadOnly) {
                    $existingItem = Get-Item -LiteralPath $snapshotFullPath -Force
                    $existingItem.IsReadOnly = $true
                }
                $snapshot = Get-StableFileIdentity $snapshotFullPath 'snapshot'
                if (-not $snapshot.ReadOnly) {
                    Inconclusive ('failed to make the existing snapshot read-only: ' + $snapshotFullPath)
                }
            } else {
                if (-not (Test-Path -LiteralPath $snapshotDirectory -PathType Container)) {
                    New-Item -ItemType Directory -Path $snapshotDirectory -Force | Out-Null
                }

                $tempSnapshot = Join-Path $snapshotDirectory ('.' + [System.IO.Path]::GetFileName($snapshotFullPath) + '.tmp-' + [Guid]::NewGuid().ToString('N'))
                try {
                    Copy-Item -LiteralPath $source.Path -Destination $tempSnapshot -Force
                    $tempItem = Get-Item -LiteralPath $tempSnapshot -Force
                    if ($tempItem.IsReadOnly) {
                        $tempItem.IsReadOnly = $false
                    }
                    $sourceMtime = ConvertFrom-IsoUtc $source.LastWriteUtc 'source artifact lastWriteUtc'
                    $tempItem.LastWriteTimeUtc = $sourceMtime

                    $tempIdentity = Get-StableFileIdentity $tempSnapshot 'snapshot temp copy'
                    if ($tempIdentity.SizeBytes -ne $source.SizeBytes -or
                        $tempIdentity.Sha256 -ne $source.Sha256 -or
                        $tempIdentity.LastWriteUtc -ne $source.LastWriteUtc) {
                        Inconclusive 'snapshot copy does not match the source artifact (size, sha256, or mtime contradiction).'
                    }

                    if (Test-Path -LiteralPath $snapshotFullPath) {
                        Inconclusive ('snapshot path appeared while copying; refusing to overwrite: ' + $snapshotFullPath)
                    }
                    Move-Item -LiteralPath $tempSnapshot -Destination $snapshotFullPath
                } catch {
                    if (Test-Path -LiteralPath $tempSnapshot) {
                        Remove-Item -LiteralPath $tempSnapshot -Force -ErrorAction SilentlyContinue
                    }
                    Inconclusive ('failed to create read-only snapshot: ' + $_.Exception.Message)
                }

                $snapshotItem = Get-Item -LiteralPath $snapshotFullPath -Force
                $snapshotItem.IsReadOnly = $true
                $snapshot = Get-StableFileIdentity $snapshotFullPath 'snapshot'
                if (-not $snapshot.ReadOnly) {
                    Inconclusive ('failed to set the snapshot read-only attribute: ' + $snapshotFullPath)
                }
                if ($snapshot.SizeBytes -ne $source.SizeBytes -or
                    $snapshot.Sha256 -ne $source.Sha256 -or
                    $snapshot.LastWriteUtc -ne $source.LastWriteUtc) {
                    Inconclusive 'snapshot does not match the source artifact after finalization.'
                }
            }

            # 复制期间源文件若发生变化，快照对应的身份就不再是确定点，必须拒绝记录。
            $sourceAfter = Get-StableFileIdentity $source.Path 'source artifact after snapshot'
            if ($sourceAfter.SizeBytes -ne $source.SizeBytes -or
                $sourceAfter.Sha256 -ne $source.Sha256 -or
                $sourceAfter.LastWriteUtc -ne $source.LastWriteUtc) {
                Inconclusive 'source artifact changed while the snapshot was being created; identity is inconsistent.'
            }

            $generatedAt = (Get-Date).ToUniversalTime().ToString('o')
            $record = [ordered]@{
                schemaVersion = 2
                generatedAtUtc = $generatedAt
                mode = 'snapshot'
                artifact = [ordered]@{
                    path = $snapshot.PathRelative
                    absolutePath = $snapshot.Path
                    role = 'snapshot'
                    exists = $true
                    sizeBytes = $snapshot.SizeBytes
                    sha256 = $snapshot.Sha256
                    sha256Independent = $snapshot.Sha256Independent
                    sha256Method = $snapshot.Sha256Method
                    lastWriteUtc = $snapshot.LastWriteUtc
                    sampledAtUtc = $snapshot.SampledAtUtc
                    readOnly = $snapshot.ReadOnly
                }
                sourceArtifact = [ordered]@{
                    path = $source.PathRelative
                    absolutePath = $source.Path
                    sizeBytes = $source.SizeBytes
                    sha256 = $source.Sha256
                    sha256Independent = $source.Sha256Independent
                    sha256Method = $source.Sha256Method
                    lastWriteUtc = $source.LastWriteUtc
                    sampledAtUtc = $source.SampledAtUtc
                }
                snapshot = [ordered]@{
                    path = $snapshot.PathRelative
                    absolutePath = $snapshot.Path
                    exists = $true
                    sizeBytes = $snapshot.SizeBytes
                    sha256 = $snapshot.Sha256
                    sha256Independent = $snapshot.Sha256Independent
                    sha256Method = $snapshot.Sha256Method
                    lastWriteUtc = $snapshot.LastWriteUtc
                    sampledAtUtc = $snapshot.SampledAtUtc
                    readOnly = $snapshot.ReadOnly
                }
                verdict = [ordered]@{
                    sourceMatchesSnapshot = $true
                    result = 'SNAPSHOT'
                }
            }

            Write-IdentityRecord $record 'snapshot'

            Write-Host ('snapshot:             ' + $snapshot.Path)
            Write-Host ('snapshot_read_only:   ' + $snapshot.ReadOnly.ToString().ToLowerInvariant())
            Write-Host ('snapshot_sha256:      ' + $snapshot.Sha256)
            Write-Host ('snapshot_sha256_indep:' + $snapshot.Sha256Independent)
            Write-Host ('snapshot_size_bytes:  ' + $snapshot.SizeBytes)
            Write-Host ('snapshot_last_write:  ' + $snapshot.LastWriteUtc)
            Write-Host ('sampled_at_utc:       ' + $snapshot.SampledAtUtc)
            Write-Host ('source_sha256:        ' + $source.Sha256)
            Write-Host ('source_size_bytes:    ' + $source.SizeBytes)
            Write-Verdict 'SNAPSHOT'
            exit 0
        }
    }
}
catch {
    Write-Host ('ERROR: ' + $_.Exception.Message) -ForegroundColor Red
    Write-Verdict 'INCONCLUSIVE'
    exit 1
}
