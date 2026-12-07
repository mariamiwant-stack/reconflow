<#
  waf-matrix.ps1 - low-rate матрица покрытия WAF.
  Только для авторизованного тестирования в рамках согласованного скоупа.

  Запуск не начнётся, пока одновременно не выполнено:
    1) ключ -Authorized
    2) "authorized": true в scope-файле
    3) заполненный policyUrl
    4) в каждой точке есть плейсхолдер {INJ}

  Без них скрипт работает как dry-run и только печатает план.
#>
[CmdletBinding()]
param(
    [string]$ScopeFile = ".\waf-scope.json",
    [string]$OutDir    = ".\waf-out",
    [switch]$Authorized,
    [switch]$RateLadder
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ScopeFile)) { throw "Не найден scope-файл: $ScopeFile" }
$scope = Get-Content -LiteralPath $ScopeFile -Raw | ConvertFrom-Json

$points         = @($scope.points | Where-Object { $_ -and $_.url })
$badPoints      = @($points | Where-Object { $_.url -notmatch '\{INJ\}' })
$challengeLimit = if ($scope.maxChallengeHits) { [int]$scope.maxChallengeHits } else { 3 }
$delay          = if ($scope.delayMs) { [Math]::Max(1000, [int]$scope.delayMs) } else { 1500 }

if (-not ($Authorized -and $scope.authorized -eq $true)) {
    Write-Host "DRY-RUN - запросы не отправляются." -ForegroundColor Yellow
    Write-Host "Для запуска нужно: -Authorized + `"authorized`": true + заполненный policyUrl"
    Write-Host ("Точек в скоупе: {0}" -f $points.Count)
    $points | ForEach-Object { Write-Host ("  - {0}: {1}" -f $_.name, $_.url) }
    if ($badPoints.Count -gt 0) {
        Write-Host "`nВНИМАНИЕ: точки без плейсхолдера {INJ} - прогон с ними бессмыслен:" -ForegroundColor Red
        $badPoints | ForEach-Object { Write-Host ("  ! {0}" -f $_.name) -ForegroundColor Red }
    }
    return
}
if ([string]::IsNullOrWhiteSpace($scope.policyUrl)) {
    throw "policyUrl пуст: без ссылки на правила программы прогон не начинаю."
}
if ($badPoints.Count -gt 0) {
    throw "В точках нет плейсхолдера {INJ}: все тесты уйдут в один и тот же URL. Пример: https://host/search?q={INJ}"
}

$UA          = "WAFScope/1.0 (authorized assessment; $($scope.policyUrl))"
$ChallengeRx = '(?i)(_cf_chl_opt|Security check|challenge-platform|cf-error-details)'
$BlockCodes  = @(403, 406, 503)

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$tmpBody = Join-Path $OutDir "_body.tmp"
$tmpHdr  = Join-Path $OutDir "_hdr.tmp"

$Tests = @(
    [pscustomobject]@{ Id = "xss";        Payload = '<script>alert(1)</script>'; Marker = "alert(1)" }
    [pscustomobject]@{ Id = "sqli-quote"; Payload = "'";                          Marker = $null }
    [pscustomobject]@{ Id = "sqli-bool";  Payload = "1'AND'1'='2";                Marker = $null }
    [pscustomobject]@{ Id = "traversal";  Payload = "../../../../etc/passwd";     Marker = "root:" }
    [pscustomobject]@{ Id = "ssti";       Payload = '${7*7}';                     Marker = "49" }
    [pscustomobject]@{ Id = "cmdi";       Payload = ";id";                        Marker = $null }
    [pscustomobject]@{ Id = "ssrf";       Payload = "http://127.0.0.1/";          Marker = $null }
)

function Invoke-Probe {
    param(
        [string]$Url,
        [int]$DelayMs = -1
    )
    if ($DelayMs -lt 0) { $DelayMs = $delay }
    foreach ($f in @($tmpBody, $tmpHdr)) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }

    $meta = (& curl.exe -s -o $tmpBody -D $tmpHdr --max-time 20 -A $UA -w "%{http_code}|%{size_download}|%{content_type}" $Url 2>$null) -join ""
    Start-Sleep -Milliseconds $DelayMs

    $p = "$meta".Split("|")
    $code = 0;  [void][int]::TryParse($p[0], [ref]$code)
    $size = 0;  if ($p.Count -gt 1) { [void][int]::TryParse($p[1], [ref]$size) }
    $ctype = ""; if ($p.Count -gt 2) { $ctype = $p[2] }

    $body = ""
    if (Test-Path -LiteralPath $tmpBody) {
        $body = [string](Get-Content -LiteralPath $tmpBody -Raw -ErrorAction SilentlyContinue)
    }
    $hdr = ""
    if (Test-Path -LiteralPath $tmpHdr) {
        $hdr = [string](Get-Content -LiteralPath $tmpHdr -Raw -ErrorAction SilentlyContinue)
    }

    [pscustomobject]@{ Code = $code; Size = $size; CType = $ctype; Body = $body; Headers = $hdr }
}

# Challenge ловим и по телу, и по заголовку cf-mitigated - страница проверки часто отдаётся с кодом 200.
function Get-Verdict {
    param($Resp, $Marker)
    if ($Resp.Headers -match '(?im)^cf-mitigated:\s*challenge') { return "CHALLENGED" }
    if ($Resp.Body    -match $ChallengeRx)                     { return "CHALLENGED" }
    if ($Resp.Code -eq 429)                                    { return "RATE-LIMITED" }
    if ($BlockCodes -contains $Resp.Code)                      { return "BLOCKED" }
    if ($Resp.Code -eq 0)                                      { return "ERROR" }
    if ($Marker -and $Resp.Body -and $Resp.Body.Contains($Marker)) { return "PASSED-REFLECTED" }
    return "ALLOWED"
}

$results    = New-Object System.Collections.Generic.List[object]
$challenges = 0

:outer foreach ($pt in $points) {
    $base = Invoke-Probe -Url ($pt.url.Replace("{INJ}", "1"))
    $bv   = Get-Verdict $base $null
    if ($bv -eq "CHALLENGED") { $challenges++ }
    Write-Host ("[{0}] baseline: {1} / {2} b / {3}" -f $pt.name, $base.Code, $base.Size, $bv)
    $results.Add([pscustomobject]@{ Point = $pt.name; Test = "baseline"; Encoding = "raw"; Status = $base.Code; Size = $base.Size; Verdict = $bv })

    foreach ($t in $Tests) {
        foreach ($enc in @("raw", "urlenc", "dblenc")) {
            $p = $t.Payload
            if ($enc -eq "urlenc") { $p = [uri]::EscapeDataString($p) }
            if ($enc -eq "dblenc") { $p = [uri]::EscapeDataString([uri]::EscapeDataString($p)) }

            $r = Invoke-Probe -Url ($pt.url.Replace("{INJ}", $p))
            $v = Get-Verdict $r $t.Marker
            if ($v -eq "CHALLENGED") { $challenges++ }

            $results.Add([pscustomobject]@{ Point = $pt.name; Test = $t.Id; Encoding = $enc; Status = $r.Code; Size = $r.Size; Verdict = $v })
            Write-Host ("  {0,-11} {1,-7} {2,4}  {3}" -f $t.Id, $enc, $r.Code, $v)

            if ($challenges -ge $challengeLimit) {
                Write-Host "СТОП: цель отдаёт challenge - нужен allowlist IP, иначе данные недостоверны." -ForegroundColor Red
                break outer
            }
        }
    }
}

if ($RateLadder -and $points.Count -gt 0) {
    Write-Host "`n== лестница rate-limit ==" -ForegroundColor Cyan
    $probeUrl = $points[0].url.Replace("{INJ}", "1")
    $pre      = Invoke-Probe -Url $probeUrl

    if ((Get-Verdict $pre $null) -eq "CHALLENGED") {
        Write-Host "  baseline под challenge - rate-limit не измеряется." -ForegroundColor Yellow
        $results.Add([pscustomobject]@{ Point = "rate-limit"; Test = "ladder"; Encoding = ""; Status = $pre.Code; Size = $pre.Size; Verdict = "NOT MEASURABLE (challenge active)" })
    }
    else {
        $threshold  = $null
        $stopReason = $null

        :ladder foreach ($rps in @(1, 2, 5, 10)) {
            $count = $rps * 8
            $gap   = [Math]::Max(100, [int](1000 / $rps))
            $hit   = 0

            for ($i = 0; $i -lt $count; $i++) {
                $r = Invoke-Probe -Url $probeUrl -DelayMs $gap
                $v = Get-Verdict $r $null

                if ($v -eq "RATE-LIMITED") { $hit++ }
                if ($v -eq "CHALLENGED") {
                    $challenges++
                    $stopReason = "challenge"
                    break ladder
                }
            }

            Write-Host ("  {0} rps: 429 = {1}/{2}" -f $rps, $hit, $count)
            if ($hit -gt 0) { $threshold = $rps; break ladder }
        }

        if ($stopReason -eq "challenge") {
            Write-Host "  CHALLENGE во время лестницы - замер прекращён." -ForegroundColor Yellow
            $results.Add([pscustomobject]@{ Point = "rate-limit"; Test = "ladder"; Encoding = ""; Status = 0; Size = 0; Verdict = "NOT MEASURABLE (challenge emerged)" })
        }
        elseif ($threshold) {
            $results.Add([pscustomobject]@{ Point = "rate-limit"; Test = "ladder"; Encoding = ""; Status = 429; Size = 0; Verdict = "LIMITED at $threshold rps" })
        }
        else {
            $results.Add([pscustomobject]@{ Point = "rate-limit"; Test = "ladder"; Encoding = ""; Status = 0; Size = 0; Verdict = "no 429 up to 10 rps" })
        }
    }
}

$valid = ($results | Where-Object { $_.Verdict -eq "CHALLENGED" }).Count -eq 0
$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# WAF coverage matrix")
[void]$md.AppendLine("")
[void]$md.AppendLine("- Дата: $(Get-Date -Format s)")
[void]$md.AppendLine("- Policy: $($scope.policyUrl)")
[void]$md.AppendLine("- Точек: $($points.Count), задержка: $($delay) мс")
[void]$md.AppendLine("- Challenge-ответов: $challenges")
if (-not $valid) {
    [void]$md.AppendLine("")
    [void]$md.AppendLine("> ВНИМАНИЕ: в прогоне есть challenge-ответы. Матрица покрытия в таком виде недостоверна, нужен allowlist IP.")
}
[void]$md.AppendLine("")
[void]$md.AppendLine("| Точка | Тест | Кодировка | Код | Байт | Вердикт |")
[void]$md.AppendLine("|---|---|---|---:|---:|---|")
foreach ($r in $results) {
    [void]$md.AppendLine(("| {0} | {1} | {2} | {3} | {4} | **{5}** |" -f $r.Point, $r.Test, $r.Encoding, $r.Status, $r.Size, $r.Verdict))
}
[void]$md.AppendLine("")
[void]$md.AppendLine("## Сводка")
$results | Group-Object Verdict | Sort-Object Count -Descending | ForEach-Object {
    [void]$md.AppendLine(("- {0}: {1}" -f $_.Name, $_.Count))
}

$mdPath   = Join-Path $OutDir "WAF-matrix.md"
$jsonPath = Join-Path $OutDir "WAF-matrix.json"
$md.ToString() | Out-File -LiteralPath $mdPath -Encoding utf8
$results | ConvertTo-Json -Depth 4 | Out-File -LiteralPath $jsonPath -Encoding utf8

Write-Host "`nГотово: $mdPath" -ForegroundColor Green
