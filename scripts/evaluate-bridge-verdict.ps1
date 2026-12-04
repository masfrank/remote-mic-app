<#
.SYNOPSIS
  计算 SayAll Bridge 验收结论，把判定逻辑收敛为可测试的纯函数。

.DESCRIPTION
  规则（五项必须同时满足）：
    GatesFailed      == 0
    BlockingCount    == 0
    ReviewParsed     == 1
    IdentityValid    == 1
    OpenHighSeverity == 0

  只有以上五项全部成立才输出 ACCEPTED 并 exit 0；其余一切情况（包括
  ReviewParsed == 0，即审查明细缺失或无法解析）一律输出 NOT_ACCEPTED 并
  exit 1。ReviewParsed == 0 绝不能被当作“空审查结果”默认通过。

  判定逻辑集中在 Get-BridgeAcceptanceVerdict：它只依赖传入的五个值，
  不读写外部状态，可 dot-source 后直接做单元测试：
    . .\scripts\evaluate-bridge-verdict.ps1
    Get-BridgeAcceptanceVerdict -GatesFailed 0 -BlockingCount 0 `
        -ReviewParsed 1 -IdentityValid 1 -OpenHighSeverity 0

  五个参数必须全部显式传入；缺失任一参数按 NOT_ACCEPTED 处理并 exit 1。

.PARAMETER GatesFailed
  失败门禁数量。期望 0。

.PARAMETER BlockingCount
  阻断问题数量。期望 0。

.PARAMETER ReviewParsed
  审查明细是否成功解析：1 = 成功，0 = 缺失或无法解析。期望 1。

.PARAMETER IdentityValid
  产物身份校验是否通过：1 = 通过。期望 1。

.PARAMETER OpenHighSeverity
  未关闭的高严重度问题数量。期望 0。

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\evaluate-bridge-verdict.ps1 `
      -GatesFailed 0 -BlockingCount 0 -ReviewParsed 1 -IdentityValid 1 -OpenHighSeverity 0
#>
[CmdletBinding()]
param(
    [int] $GatesFailed,
    [int] $BlockingCount,
    [int] $ReviewParsed,
    [int] $IdentityValid,
    [int] $OpenHighSeverity
)

function Get-BridgeAcceptanceVerdict {
    [CmdletBinding()]
    param(
        [int] $GatesFailed,
        [int] $BlockingCount,
        [int] $ReviewParsed,
        [int] $IdentityValid,
        [int] $OpenHighSeverity
    )

    # 仅作用于本函数作用域，dot-source 时不影响调用方会话。
    Set-StrictMode -Version Latest

    # 每项都记录是否被显式传入。未传入的值在 PowerShell 中会退化为 0，
    # 因此绝不能用默认值参与判定：Bound 为 false 时 Pass 必须为 false。
    $criteria = @(
        [pscustomobject]@{
            Name     = 'GatesFailed'
            Expected = 0
            Actual   = $GatesFailed
            Bound    = $PSBoundParameters.ContainsKey('GatesFailed')
            Pass     = $PSBoundParameters.ContainsKey('GatesFailed') -and ($GatesFailed -eq 0)
        }
        [pscustomobject]@{
            Name     = 'BlockingCount'
            Expected = 0
            Actual   = $BlockingCount
            Bound    = $PSBoundParameters.ContainsKey('BlockingCount')
            Pass     = $PSBoundParameters.ContainsKey('BlockingCount') -and ($BlockingCount -eq 0)
        }
        [pscustomobject]@{
            Name     = 'ReviewParsed'
            Expected = 1
            Actual   = $ReviewParsed
            Bound    = $PSBoundParameters.ContainsKey('ReviewParsed')
            Pass     = $PSBoundParameters.ContainsKey('ReviewParsed') -and ($ReviewParsed -eq 1)
        }
        [pscustomobject]@{
            Name     = 'IdentityValid'
            Expected = 1
            Actual   = $IdentityValid
            Bound    = $PSBoundParameters.ContainsKey('IdentityValid')
            Pass     = $PSBoundParameters.ContainsKey('IdentityValid') -and ($IdentityValid -eq 1)
        }
        [pscustomobject]@{
            Name     = 'OpenHighSeverity'
            Expected = 0
            Actual   = $OpenHighSeverity
            Bound    = $PSBoundParameters.ContainsKey('OpenHighSeverity')
            Pass     = $PSBoundParameters.ContainsKey('OpenHighSeverity') -and ($OpenHighSeverity -eq 0)
        }
    )

    $missing = @(
        foreach ($criterion in $criteria) {
            if (-not $criterion.Bound) {
                $criterion.Name
            }
        }
    )

    # 任何一项不满足即拒绝；不接受空结果默认通过。
    $accepted = @($criteria | Where-Object { -not $_.Pass }).Count -eq 0

    [pscustomobject]@{
        Accepted          = $accepted
        Verdict           = if ($accepted) { 'ACCEPTED' } else { 'NOT_ACCEPTED' }
        MissingParameters = [string[]] $missing
        Criteria          = [object[]] $criteria
    }
}

# dot-source 时只定义函数，供测试直接调用；正常执行时才进入判定入口。
if ($MyInvocation.InvocationName -eq '.') {
    return
}

$result = Get-BridgeAcceptanceVerdict @PSBoundParameters

Write-Output 'Bridge acceptance verdict'
foreach ($criterion in $result.Criteria) {
    $actualText = if ($criterion.Bound) { [string] $criterion.Actual } else { '<missing>' }
    $judgement = if ($criterion.Pass) { 'PASS' } else { 'FAIL' }
    Write-Output ("  {0}: actual={1} expected={2} => {3}" -f $criterion.Name, $actualText, $criterion.Expected, $judgement)
}
if ($result.MissingParameters.Count -gt 0) {
    Write-Output ("  ERROR: missing required parameter(s): {0}" -f ($result.MissingParameters -join ', '))
}
Write-Output ("Verdict: {0}" -f $result.Verdict)

if ($result.Accepted) {
    exit 0
}
exit 1
