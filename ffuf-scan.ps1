<#
  ffuf-scan.ps1 — калиброванный ffuf-скан для авторизованного теста
  Запуск: .\ffuf-scan.ps1 -Target https://example.com -Wordlist .\wordlist_common.txt
#>
param(
  [string]$Target    = "https://example.com",
  [string]$Wordlist  = ".\wordlist_common.txt",
  [double]$Rate      = 4,          # req/s — не злим WAF и не кладём прод
  [int]$Threads      = 10,
  [string]$OutDir    = ".\ffuf-out"
)

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Идентифицирующий UA — так надо, а не ради обхода WAF
$UA = "PentestScope/1.0 (authorized-assessment; contact: pentest@example.com)"

$Common = @(
  "-H", "User-Agent: $UA",
  "-H", "Accept: text/html,application/json;q=0.9,*/*;q=0.8",
  "-H", "Accept-Language: en-US,en;q=0.9",
  "-mc", "200,201,204,206,301,302,303,307,308,401,403,405,500",
  "-ac",                                   # <-- ключевое: авто-калибровка wildcard
  "-acc", "zzq7x2k9",                      # детерминированная строка калибровки
  "-fr", "(?i)(access denied|attention required|just a moment|request blocked|cf-error)",
  "-t", "$Threads",
  "-rate", "$Rate",
  "-timeout", "12",
  "-sf",                                   # стоп, если >95% ответов — ошибки (нас забанили)
  "-s",                                    # тихий вывод, только результаты
  "-of", "json"
)

Write-Host "== 1/4 root ==" -ForegroundColor Cyan
ffuf -u "$Target/FUZZ" -w $Wordlist @Common -o "$OutDir\root.json"

Write-Host "== 2/4 расширения на root ==" -ForegroundColor Cyan
ffuf -u "$Target/FUZZ" -w $Wordlist -e ".js,.json,.map,.env,.bak,.old,.zip,.txt,.xml" `
     @Common -o "$OutDir\root-ext.json"

Write-Host "== 3/4 API ==" -ForegroundColor Cyan
ffuf -u "$Target/api/FUZZ" -w ".\wordlist_common.txt" @Common `
     -mr "(?i)(version|build|swagger|openapi|graphql|uptime)" `
     -o "$OutDir\api.json"

Write-Host "== 4/4 локали (закрытые разделы из robots) ==" -ForegroundColor Cyan
$locales = "en","ua","de","pl","es","ka","ru","hu","it","zh-cn","tr","kk","pt"
$sens = ".\wordlist_common.txt"   # balance,history,settings,usd-card/settings,loading
foreach ($l in $locales) {
  ffuf -u "$Target/$l/FUZZ" -w $sens @Common -o "$OutDir\loc-$l.json"
}