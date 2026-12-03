param(
    [switch]$StopTargets,
    [switch]$AssistOpenApi,
    [string]$Output = ''
)
# Benchmark com gabarito contra o VAmPI (benchmarks/vampi/ground-truth.json).
# Sobe os dois modos da MESMA imagem fixada por digest, só em loopback, extrai o código-fonte da
# própria imagem para a análise de fontes e roda o harness opt-in pela suíte local de integração.
# Pré-requisitos: Docker/Rancher ativo, sentinel-postgres/rabbitmq no ar e imagem do sandbox atual
# (scripts/build-plugin-sandbox.ps1 depois de mudanças em PluginHost/Contracts).
$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Split-Path $PSScriptRoot -Parent))
$image = 'erev0s/vampi@sha256:7ba0b0a8a2f2a33059054b13c98e932c3102687bd3f687df8952e36575927f1b'
$modes = @(
    @{ Name = 'vuln';   Flag = '1'; Port = 15100 },
    @{ Name = 'secure'; Flag = '0'; Port = 15101 }
)
$benchRoot = Join-Path $repoRoot '.local\benchmark'
if (-not $Output) { $Output = Join-Path $benchRoot 'results' }
if ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Output)) -ieq 'C:\') { throw 'Saída do benchmark não pode ficar no disco C:.' }
New-Item -ItemType Directory -Force -Path $Output | Out-Null

docker image inspect $image *> $null
if ($LASTEXITCODE -ne 0) { throw "Imagem $image ausente. Baixe-a explicitamente (docker pull) antes do benchmark." }

$source = Join-Path $benchRoot 'vampi-src\vampi'
if (-not (Test-Path -LiteralPath (Join-Path $source 'openapi_specs\openapi3.yml'))) {
    New-Item -ItemType Directory -Force -Path (Join-Path $benchRoot 'vampi-src') | Out-Null
    $cid = (docker create $image).Trim()
    try { docker cp "${cid}:/vampi" (Join-Path $benchRoot 'vampi-src') | Out-Null } finally { docker rm $cid | Out-Null }
}

foreach ($mode in $modes) {
    $name = "sentinel-bench-vampi-$($mode.Name)"
    # O Docker avisa no stderr quando o kernel não limita swap; no Windows PowerShell 5.1 isso viraria erro
    # terminante sob Stop. Relaxa só em volta da chamada nativa e decide pelo código de saída.
    $ErrorActionPreference = 'Continue'
    docker rm -f $name 2>&1 | Out-Null
    docker run -d --name $name -p "127.0.0.1:$($mode.Port):5000" -e "vulnerable=$($mode.Flag)" -e 'tokentimetolive=300' `
        --memory 256m --restart no $image 2>&1 | Out-Null
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "Falha ao iniciar $name." }
}
foreach ($mode in $modes) {
    $ready = $false
    # O SQLite do VAmPI pode ficar "database is locked" logo após subir (createdb responde 500 por alguns
    # segundos); espera até 2 minutos antes de desistir.
    for ($i = 0; $i -lt 120 -and -not $ready; $i++) {
        try { $ready = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 "http://127.0.0.1:$($mode.Port)/createdb").StatusCode -eq 200 } catch { Start-Sleep -Seconds 1 }
    }
    if (-not $ready) { throw "VAmPI $($mode.Name) não respondeu em http://127.0.0.1:$($mode.Port)/." }
}

$env:SENTINEL_BENCHMARK_VAMPI_VULNERABLE = 'http://127.0.0.1:15100/'
$env:SENTINEL_BENCHMARK_VAMPI_SECURE = 'http://127.0.0.1:15101/'
$env:SENTINEL_BENCHMARK_VAMPI_SOURCE = $source
$env:SENTINEL_BENCHMARK_OUTPUT = $Output
if ($AssistOpenApi) { $env:SENTINEL_BENCHMARK_ASSIST_OPENAPI = '1' } else { Remove-Item Env:SENTINEL_BENCHMARK_ASSIST_OPENAPI -ErrorAction SilentlyContinue }
try {
    # Processo filho: o stderr do xUnit/dotnet fica nativo e não vira erro terminante do Windows PowerShell 5.1
    # quando a saída deste script é capturada. O resultado vem do código de saída.
    $ErrorActionPreference = 'Continue'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'test-local.ps1') -Filter 'FullyQualifiedName~VampiBenchmarkTests' -Verbosity normal 2>&1 | ForEach-Object { "$_" }
    $testExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($testExit -ne 0) { Write-Warning "Harness do benchmark terminou com código $testExit; veja *-error.txt na pasta de resultados." }
}
finally {
    Remove-Item Env:SENTINEL_BENCHMARK_VAMPI_VULNERABLE, Env:SENTINEL_BENCHMARK_VAMPI_SECURE, Env:SENTINEL_BENCHMARK_VAMPI_SOURCE, Env:SENTINEL_BENCHMARK_OUTPUT, Env:SENTINEL_BENCHMARK_ASSIST_OPENAPI -ErrorAction SilentlyContinue
    if ($StopTargets) { $ErrorActionPreference = 'Continue'; foreach ($mode in $modes) { docker rm -f "sentinel-bench-vampi-$($mode.Name)" 2>&1 | Out-Null } }
}
$latest = Get-ChildItem -LiteralPath $Output -Directory | Sort-Object Name -Descending | Select-Object -First 1
if ($latest) { Write-Host "Placar: $(Join-Path $latest.FullName 'score.md')" }
